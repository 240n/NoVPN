//! Optional bootstrap for the manual Steam check. Only the VPN-scoped
//! helper calls this module, and only when there is no download history.
//! A directory lists names, never IPs or permission to change a route.
use crate::{
    cloudflare::SERVERS,
    dns,
    downloads::wire,
    measure::{self, Network},
    report::{Attempt, Failure, Mode},
    transport::{self, Timed},
};
use rustls::{pki_types::ServerName, ClientConnection, StreamOwned};
use serde_json::Value;
use socket2::SockRef;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::{Duration, Instant},
};

const HOST: &str = "api.steampowered.com";
const REQUEST: &[u8] = concat!(
    "GET /IContentServerDirectoryService/GetServersForSteamPipe/v1/",
    "?input_json=%7B%22cell_id%22%3A0%2C%22max_servers%22%3A8%7D HTTP/1.1\r\n",
    "Host: api.steampowered.com\r\nAccept: application/json\r\n",
    "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
)
.as_bytes();
const MAX_BODY: usize = 65536;
const MAX_HEADER: usize = 16384;

// Steam can return more rows than requested. Keep directory order and
// exclude proxies, restricted entries and endpoints requiring a rewrite.
fn candidate(row: &Value) -> Option<&str> {
    let host = row.get("host")?.as_str()?;
    if !wire::content(host)
        || !matches!(row.get("type")?.as_str()?, "SteamCache" | "CDN")
        || !matches!(
            row.get("https_support")?.as_str()?,
            "mandatory" | "optional"
        )
        || row.get("vhost").is_some_and(|v| v != host && v != "")
        || row.get("port").is_some_and(|v| v.as_u64() != Some(443))
        || ["use_as_proxy", "steam_china_only"]
            .iter()
            .any(|k| row.get(*k).is_some_and(|v| v.as_bool() != Some(false)))
        || row
            .get("proxy_request_path_template")
            .is_some_and(|v| v != "")
        || row
            .get("allowed_app_ids")
            .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
    {
        return None;
    }
    Some(host)
}

fn parse(body: &[u8]) -> Option<Vec<String>> {
    if body.is_empty() || body.len() > MAX_BODY {
        return None;
    }
    let data: Value = serde_json::from_slice(body).ok()?;
    let rows = data.get("response")?.get("servers")?.as_array()?;
    let mut names = Vec::new();
    for host in rows.iter().take(64).filter_map(candidate) {
        if !names.iter().any(|name| name == host) {
            names.push(host.to_owned());
            if names.len() == wire::CHECK_NAMES {
                break;
            }
        }
    }
    (!names.is_empty()).then_some(names)
}

fn body(input: impl Read) -> Option<Vec<u8>> {
    // Limit total bytes even for a missing newline or many tiny chunks.
    let mut stream = BufReader::new(input.take((MAX_BODY + MAX_HEADER + 8192) as u64));
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read_until(b'\n', &mut head).ok()? == 0 || head.len() > MAX_HEADER {
            return None;
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 96];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(&head).ok()? != httparse::Status::Complete(head.len())
        || response.code != Some(200)
    {
        return None;
    }
    let (mut length, mut chunked, mut json) = (None, false, false);
    for header in response.headers.iter() {
        let v = std::str::from_utf8(header.value).ok()?.trim();
        if header.name.eq_ignore_ascii_case("Content-Type") {
            if json
                || !v
                    .split(';')
                    .next()?
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            {
                return None;
            }
            json = true;
        } else if header.name.eq_ignore_ascii_case("Content-Length") {
            if length.is_some() || !v.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            length = Some(v.parse::<usize>().ok()?);
        } else if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            if chunked || !v.eq_ignore_ascii_case("chunked") {
                return None;
            }
            chunked = true;
        } else if header.name.eq_ignore_ascii_case("Content-Encoding")
            && !v.eq_ignore_ascii_case("identity")
        {
            return None;
        }
    }
    if !json || chunked == length.is_some() {
        return None;
    }
    if let Some(size) = length {
        if !(1..=MAX_BODY).contains(&size) {
            return None;
        }
        let mut bytes = vec![0; size];
        stream.read_exact(&mut bytes).ok()?;
        return Some(bytes);
    }
    let mut bytes = Vec::new();
    for _ in 0..=256 {
        let mut line = Vec::new();
        stream.read_until(b'\n', &mut line).ok()?;
        let digits = line.strip_suffix(b"\r\n")?;
        if digits.len() > 8 || !digits.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let size = usize::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
        let pos = bytes.len();
        if size > MAX_BODY - pos {
            return None;
        }
        bytes.resize(pos + size, 0);
        stream.read_exact(&mut bytes[pos..]).ok()?;
        let mut end = [0; 2];
        stream.read_exact(&mut end).ok()?;
        if end != *b"\r\n" {
            return None;
        }
        if size == 0 {
            return (!bytes.is_empty()).then_some(bytes);
        }
    }
    None
}

fn address(net: &Network, device: &str, deadline: Instant) -> Option<Ipv4Addr> {
    for server in SERVERS {
        if measure::device(server, net.mark).as_deref() != Some(device) {
            return None;
        }
        let until = deadline.min(Instant::now() + Duration::from_millis(850));
        let Ok((q, answer)) = dns::ask_wire(net, HOST, server, until, &mut Attempt::new(HOST))
        else {
            continue;
        };
        if !wire::matches_query(&q, &answer, q.len()) {
            continue;
        }
        match dns::parse(HOST, u16::from_be_bytes([q[0], q[1]]), &answer) {
            Ok(ip) => return Some(ip),
            Err(Failure::Name | Failure::DnsRefused | Failure::NoAddress | Failure::Private) => {
                return None
            }
            Err(_) => continue,
        }
    }
    None
}

pub(super) fn names(net: &Network, device: &str) -> Option<Vec<String>> {
    if net.mode != Mode::Vpn || !measure::tunnel(device) || device == net.wan {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(3500);
    let ip = address(net, device, deadline)?;
    let socket = net.socket(false).ok()?;
    if net.check(&socket, ip).ok()? != device {
        return None;
    }
    let left = deadline.checked_duration_since(Instant::now())?;
    socket
        .connect_timeout(&SocketAddr::from((ip, 443)).into(), left)
        .ok()?;
    let bound = |sock: &socket2::Socket| {
        sock.mark().ok() == Some(net.mark)
            && sock.device().ok().flatten().as_deref() == Some(device.as_bytes())
            && net.interface(sock).as_deref() == Some(device)
            && measure::device(ip, net.mark).as_deref() == Some(device)
    };
    if !bound(&socket) {
        return None;
    }
    let name = ServerName::try_from(HOST).ok()?;
    let conn = ClientConnection::new(transport::config(), name).ok()?;
    let mut tls = StreamOwned::new(
        conn,
        Timed {
            stream: TcpStream::from(socket),
            deadline,
        },
    );
    tls.write_all(REQUEST).ok()?;
    tls.flush().ok()?;
    let records = body(&mut tls)?;
    if !bound(&SockRef::from(&tls.sock.stream)) {
        return None;
    }
    parse(&records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io;

    const GOOD: &str = "cache1-fra1.steamcontent.com";
    fn row(host: &str) -> Value {
        json!({"host":host,"type":"SteamCache","vhost":host,"https_support":"mandatory",
            "cell_id":24,"priority_class":0,"num_entries_in_client_list":3,"weighted_load":0.1})
    }
    fn directory(records: Vec<Value>) -> Option<Vec<String>> {
        parse(&serde_json::to_vec(&json!({"response":{"servers":records}})).unwrap())
    }

    #[test]
    fn stable_name_order_only_no_proxy_rewrite_or_app_restriction() {
        let mut cdn = row("google2.cdn.steampipe.steamcontent.com");
        cdn["https_support"] = json!("optional");
        cdn["type"] = json!("CDN");
        cdn["allowed_app_ids"] = json!([]);
        cdn["use_as_proxy"] = json!(false);
        let mut records = vec![
            json!({"host":GOOD}),
            row("api.steampowered.com"),
            row(GOOD),
            cdn,
            row(GOOD),
        ];
        records.extend((2..=10).map(|id| row(&format!("cache{id}-fra1.steamcontent.com"))));
        let result = directory(records).unwrap();
        assert_eq!(
            result,
            [
                GOOD,
                "google2.cdn.steampipe.steamcontent.com",
                "cache2-fra1.steamcontent.com",
                "cache3-fra1.steamcontent.com"
            ]
        );
    }

    #[test]
    fn no_user_supplied_address_even_in_a_valid_envelope() {
        for name in [
            "localhost",
            "127.0.0.1",
            "192.168.1.1",
            "cache1-fra1.steamcontent.com:443",
            "cache1-fra1.steamcontent.com.example.com",
            "cache1-fra1.steamcontent.com\r\nX: test",
            "user@cache1-fra1.steamcontent.com",
            "*.cdn.steampipe.steamcontent.com",
            "steamcommunity.com",
        ] {
            assert!(directory(vec![row(name)]).is_none());
        }
        for (field, val) in [
            ("type", json!("CS")),
            ("use_as_proxy", json!(true)),
            ("use_as_proxy", json!("false")),
            ("steam_china_only", json!(true)),
            ("https_support", json!("none")),
            ("allowed_app_ids", json!([42])),
            ("allowed_app_ids", json!(null)),
            ("proxy_request_path_template", json!("https://example.com")),
            ("vhost", json!("cache2-fra1.steamcontent.com")),
            ("port", json!(80)),
        ] {
            let mut r = row(GOOD);
            r[field] = val;
            assert!(directory(vec![r]).is_none(), "{field}");
        }
        assert!(parse(&vec![0; MAX_BODY + 1]).is_none());
        assert!(directory(vec![]).is_none());
        let mut deep = vec![json!(null); 64];
        deep.push(row(GOOD));
        assert!(directory(deep).is_none());
        assert!(parse(br#"{"servers":[]}"#).is_none());
    }

    #[test]
    fn one_fixed_anonymous_catalogue_request() {
        let request = std::str::from_utf8(REQUEST).unwrap();
        assert_eq!(request.lines().count(), 6);
        assert!(request.starts_with(
            "GET /IContentServerDirectoryService/GetServersForSteamPipe/v1/?input_json="
        ));
        assert!(request.contains("\r\nHost: api.steampowered.com\r\n"));
        assert!(![
            "Authorization",
            "Cookie",
            "Referer",
            "api_key",
            "current_connections",
            "ip_override",
            "ipv6_public",
            "app_id"
        ]
        .iter()
        .any(|key| request.contains(key)));
    }

    #[test]
    fn fragmented_or_chunked_json_is_supported_and_bounded() {
        struct Slow<'a>(&'a [u8]);
        impl Read for Slow<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let size = buf.len().min(1);
                self.0.read(&mut buf[..size])
            }
        }
        let base = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n";
        for reply in [
            "Content-Length: 2\r\n\r\n{}",
            "Transfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n",
        ] {
            assert_eq!(
                body(Slow(format!("{base}{reply}").as_bytes())).unwrap(),
                b"{}"
            );
        }
        for reply in [
            "Content-Length: 65537\r\n\r\n",
            "Content-Length: 3\r\n\r\n{}",
            "Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            "Transfer-Encoding: gzip\r\n\r\n{}",
            "Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}",
            "Transfer-Encoding: chunked\r\n\r\n10001\r\n",
            "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n",
            "Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nContent-Type:bad\r\n\r\n",
        ] {
            assert!(body(format!("{base}{reply}").as_bytes()).is_none());
        }
        for status in [101, 204, 302, 307, 403, 429, 500] {
            let frame=format!("HTTP/1.1 {status} X\r\nLocation: https://example.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}");
            assert!(body(frame.as_bytes()).is_none());
        }
        assert!(body(
            &b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\n{}"[..]
        )
        .is_none());
        assert!(body(&vec![b'a'; MAX_HEADER + 1][..]).is_none());
    }
}
