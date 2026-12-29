// One local DNS upstream for the two content suffixes only. It never sees TLS data.
// The parent creates and verifies a per-session network namespace before spawning us.
#![forbid(unsafe_code)]
use joy_boy::wire::{answer, content, question};
use joy_boy::{RESOLVERS, probe::public as global};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    net::{Ipv4Addr, UdpSocket},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
fn upstream(q: &[u8]) -> io::Result<Vec<u8>> {
    let ask = |ip: &str| -> io::Result<Vec<u8>> {
        let u = UdpSocket::bind("0.0.0.0:0")?;
        u.set_read_timeout(Some(Duration::from_millis(1000)))?;
        u.connect((ip, 53))?;
        u.send(q)?;
        let mut b = [0; 4096];
        let n = u.recv(&mut b)?;
        let end = question(q).ok_or(io::ErrorKind::InvalidInput)?.2;
        if n < end
            || q[..2] != b[..2]
            || b[2] & 0xf8 != 0x80
            || b[4..6] != [0, 1]
            || !b[12..end].eq_ignore_ascii_case(&q[12..end])
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(b[..n].to_vec())
    };
    match ask(RESOLVERS[0]) {
        Ok(v) if v[3] & 15 != 2 => Ok(v),
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(e),
        _ => ask(RESOLVERS[1]),
    }
}
fn map(alias: Ipv4Addr, ip: Ipv4Addr) -> io::Result<()> {
    let mut cmd = Command::new("/usr/bin/nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .spawn()?;
    writeln!(
        cmd.stdin.take().unwrap(),
        "add element ip joy_steam targets {{ {alias} : {ip} }}"
    )?;
    if !cmd.wait()?.success() {
        return Err(io::Error::other("mapping failed"));
    }
    Ok(())
}
fn addresses(text: &str) -> io::Result<Option<Ipv4Addr>> {
    let status = text
        .lines()
        .filter_map(|s| s.split_once("status: "))
        .find_map(|(_, s)| s.split_once(',').map(|v| v.0));
    if status == Some("SERVFAIL") {
        return Ok(None);
    }
    if status != Some("NOERROR") {
        return Err(io::Error::other("negative DNS reply"));
    }
    for l in text.lines() {
        let mut fields = l.split_ascii_whitespace();
        if fields.next().is_some_and(|s| s.ends_with('.'))
            && fields.next().is_some()
            && fields.next() == Some("IN")
            && fields.next() == Some("A")
            && let Some(a) = fields.next().and_then(|v| v.parse::<Ipv4Addr>().ok())
            && global(a)
        {
            return Ok(Some(a));
        }
    }
    Err(io::Error::other("no public DNS answer"))
}
fn resolve(host: &str) -> io::Result<Ipv4Addr> {
    for server in RESOLVERS {
        let result = Command::new("/usr/bin/dig")
            .args([
                "-r",
                "+noall",
                "+comments",
                "+answer",
                "+tries=1",
                "+time=1",
                &format!("@{server}"),
                &format!("{host}."),
                "A",
            ])
            .output()?;
        if result.status.success() {
            if let Some(ip) = addresses(&String::from_utf8_lossy(&result.stdout))? {
                return Ok(ip);
            }
        } else if result.status.code() != Some(9) {
            return Err(io::Error::other("resolver unavailable"));
        }
    }
    Err(io::Error::other("both VPN resolvers unavailable"))
}
fn main() -> io::Result<()> {
    let outer = std::env::var("JOY_OUTER_NS").unwrap_or_default();
    if !outer.starts_with("net:[")
        || fs::read_link("/proc/self/ns/net")?.to_string_lossy() == outer
        || !fs::read_to_string("/proc/net/dev")?.contains("jbwan:")
        || !fs::read_to_string("/proc/net/dev")?.contains("jbvpn:")
    {
        return Err(io::Error::other("only in isolated test network"));
    }
    let s = UdpSocket::bind("127.0.0.1:5301")?;
    let mut names = BTreeMap::<String, (Ipv4Addr, Instant)>::new();
    let mut issued = BTreeMap::<(String, Ipv4Addr), Ipv4Addr>::new();
    let mut buf = [0; 4096];
    loop {
        let (n, peer) = s.recv_from(&mut buf)?;
        let q = &buf[..n];
        let Some((host, kind, end)) = question(q) else {
            continue;
        };
        let response = if !content(&host) {
            upstream(q).unwrap_or_else(|_| answer(q, end, None, true))
        } else if kind != 1 {
            answer(q, end, None, false)
        } else {
            let mut addr = names
                .get(&host)
                .filter(|(_, t)| t.elapsed() < Duration::from_secs(40))
                .map(|(a, _)| *a);
            if addr.is_none()
                && let Ok(ip) = resolve(&host)
            {
                let key = (host.clone(), ip);
                if let Some(alias) = issued.get(&key) {
                    addr = Some(*alias);
                } else if issued.len() < 2046 {
                    let a = Ipv4Addr::from(
                        u32::from(Ipv4Addr::new(198, 18, 96, 1)) + issued.len() as u32,
                    );
                    if map(a, ip).is_ok() {
                        issued.insert(key, a);
                        addr = Some(a);
                    }
                }
                if let Some(a) = addr {
                    names.insert(host, (a, Instant::now()));
                }
            }
            if addr.is_none() {
                eprintln!("content mapping unavailable");
            }
            answer(q, end, addr, addr.is_none())
        };
        let _ = s.send_to(&response, peer);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_status_and_public_records() {
        let reply = |code: &str, ip: &str| {
            addresses(&format!(
                ";; ->>HEADER<<- opcode: QUERY, status: {code}, id: 8\ncache.example. 30 IN A {ip}\n"
            ))
        };
        assert_eq!(
            reply("NOERROR", "1.2.3.4").unwrap(),
            Some(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(reply("SERVFAIL", "1.2.3.4").unwrap(), None);
        for rc in ["NXDOMAIN", "REFUSED", "invalid"] {
            assert!(reply(rc, "1.2.3.4").is_err());
        }
        assert!(reply("NOERROR", "127.0.0.1").is_err());
    }
    #[test]
    fn match_content() {
        for n in [
            "cache1-sto2.steamcontent.com",
            "cache41-fra1.steamcontent.com",
            "fastly.cdn.steampipe.steamcontent.com",
            "google2.cdn.steampipe.steamcontent.com",
            "new-edge7.cdn.steampipe.steamcontent.com",
            "steampipe.akamaized.net",
        ] {
            assert!(content(n));
        }
        for n in [
            "store.steampowered.com",
            "steamcommunity.com",
            "lancache.steamcontent.com",
            "unknown.akamaized.net",
            "a.steamcontent.com",
            "google2.cdn.steampipe.steamcontent.com.example.com",
            "cdn.steampipe.steamcontent.com",
            "x.y.cdn.steampipe.steamcontent.com",
            "-bad.cdn.steampipe.steamcontent.com",
            "cache2-fra2.steamcontent.com.evil",
            "cache1.steamcontent.com",
        ] {
            assert!(!content(n));
        }
    }
    #[test]
    fn address_filter() {
        for n in [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "224.0.0.1",
            "198.18.98.3",
            "169.254.169.254",
            "192.0.2.1",
            "100.65.0.1",
        ] {
            assert!(!global(n.parse().unwrap()));
        }
    }
    #[test]
    fn dns_packet() {
        let mut q = vec![42, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1];
        q.extend_from_slice(b"\x03aBC\x03com\x00\x00\x01\x00\x01");
        let (n, k, end) = question(&q).unwrap();
        assert_eq!((n.as_str(), k, end), ("abc.com", 1, q.len()));
        for i in 0..q.len() {
            assert!(question(&q[..i]).is_none());
        }
        let a = answer(&q, end, Some(Ipv4Addr::new(198, 18, 96, 1)), false);
        assert_eq!(&a[6..12], &[0, 1, 0, 0, 0, 0]);
        assert_eq!(&a[a.len() - 4..], &[198, 18, 96, 1]);
        q[12] = 0xc0;
        assert!(question(&q).is_none());
    }
}
