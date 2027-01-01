//! HEAD, an explicitly requested GET comparison, or a WebSocket handshake. No redirects,
//! cookies, executable payloads, login packets or proxy environment.
use crate::{
    dns,
    measure::Network,
    plan::Service,
    report::{Attempt, Check, Failure, ResultRow},
};
use rustls::{pki_types::ServerName, ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

pub(crate) struct Timed {
    pub(crate) stream: TcpStream,
    pub(crate) deadline: Instant,
}
impl Timed {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}
impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write_vectored(bufs)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
pub(crate) fn config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(
                ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("standard TLS protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
            )
        })
        .clone()
}
// Process the first final header block only, including after e.g. 103 Early
// Hints. Bound the total for all blocks. Never use Location, cookies or body.
fn headers(stream: &mut impl Read) -> Result<u16, Failure> {
    let mut buf = [0u8; 16384];
    let (mut used, mut start) = (0usize, 0usize);
    let mut scan = 0;
    while used < buf.len() {
        let end = buf.len().min(used + 1024);
        let n = stream
            .read(&mut buf[used..end])
            .map_err(Failure::transport)?;
        if n == 0 {
            break;
        }
        used += n;
        while let Some(pos) = buf[scan..used].windows(4).position(|s| s == b"\r\n\r\n") {
            let stop = scan + pos + 4;
            let mut fields = [httparse::EMPTY_HEADER; 96];
            let mut reply = httparse::Response::new(&mut fields);
            if !reply
                .parse(&buf[start..stop])
                .is_ok_and(|s| s.is_complete())
            {
                return Err(Failure::Protocol);
            }
            match reply.code {
                Some(100 | 102..=199) => {
                    start = stop;
                    scan = stop;
                }
                Some(code @ 200..=599) => return Ok(code),
                _ => return Err(Failure::Protocol),
            }
        }
        scan = start.max(used.saturating_sub(3));
    }
    Err(Failure::Protocol)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Method<'a> {
    Head,
    SteamDirect,
    Get(&'a str),
}

impl Method<'_> {
    fn check_device(self, dev: Option<&str>) -> Result<(), Failure> {
        if let Method::Get(previous) = self {
            if Some(previous) != dev {
                return Err(Failure::Route);
            }
        }
        Ok(())
    }
}

fn http(
    stream: &mut (impl Read + Write),
    host: &str,
    kind: Check,
    method: Method<'_>,
    sent: &mut bool,
) -> Result<u16, Failure> {
    let verb = match method {
        Method::Head | Method::SteamDirect => "HEAD",
        Method::Get(_) => "GET",
    };
    write!(
        stream,
        "{verb} / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .map_err(Failure::transport)?;
    stream.flush().map_err(Failure::transport)?;
    *sent = true;
    let code = headers(stream)?;
    if (200..300).contains(&code)
        || (kind != Check::Content && matches!(code, 301 | 302 | 303 | 307 | 308))
    {
        Ok(code)
    } else {
        Err(Failure::Status(code))
    }
}

struct Endpoint<'a> {
    net: &'a Network,
    host: &'a str,
    ip: std::net::Ipv4Addr,
    port: u16,
    kind: Check,
}

impl Endpoint<'_> {
    fn request(
        &self,
        method: Method<'_>,
        observe_exit: bool,
        deadline: Instant,
        attempt: &mut Attempt,
    ) -> Result<u16, Failure> {
        let Self {
            net,
            host,
            ip,
            port,
            kind,
        } = *self;
        attempt.resolved = true;
        attempt.device = None;
        let s = net.socket(false)?;
        let dev = net.check(&s, ip)?;
        if method == Method::SteamDirect {
            if net.mode != crate::Mode::Direct || dev != net.wan {
                return Err(Failure::Route);
            }
            s.bind_device(Some(dev.as_bytes()))
                .map_err(|_| Failure::Binding)?;
            if s.mark().ok() != Some(net.mark)
                || s.device().ok().flatten().as_deref() != Some(dev.as_bytes())
            {
                return Err(Failure::Binding);
            }
        }
        // A GET is meaningful only on the same first interface. Verify both
        // the kernel's intended route and the connected socket before TLS.
        method.check_device(Some(&dev))?;
        let onward = if observe_exit && method == Method::Head && kind == Check::Site && port == 443
        {
            crate::onward::Snapshot::before(net, &dev, ip, deadline)
        } else {
            None
        };
        let limit = deadline
            .checked_duration_since(Instant::now())
            .filter(|v| !v.is_zero())
            .ok_or(Failure::Deadline)?;
        let address = SocketAddr::from((ip, port));
        let now = Instant::now();
        let connected = s.connect_timeout(&address.into(), limit.min(Duration::from_millis(2200)));
        attempt.tcp_ms = Some(now.elapsed().as_millis() as u64);
        attempt.device = net.interface(&s);
        connected.map_err(Failure::transport)?;
        method.check_device(attempt.device.as_deref())?;
        if method == Method::SteamDirect
            && (attempt.device.as_deref() != Some(&dev)
                || s.mark().ok() != Some(net.mark)
                || s.device().ok().flatten().as_deref() != Some(dev.as_bytes()))
        {
            return Err(Failure::Binding);
        }
        if net.mode.marked() && attempt.device.as_deref().is_some_and(|d| d != dev) {
            return Err(Failure::Route);
        }
        if net.mode == crate::Mode::Strict
            && s.device().ok().flatten().as_deref() != Some(net.wan.as_bytes())
        {
            return Err(Failure::Binding);
        }
        let socket = Timed {
            stream: TcpStream::from(s),
            deadline,
        };
        let name = ServerName::try_from(host.to_string()).map_err(|_| Failure::Tls)?;
        let tls = ClientConnection::new(config(), name).map_err(|_| Failure::Tls)?;
        let mut stream = StreamOwned::new(tls, socket);
        let now = Instant::now();
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|e| match Failure::transport(e) {
                    Failure::Timeout => Failure::TlsTimeout,
                    Failure::Tcp => Failure::Tcp,
                    _ => Failure::Tls,
                })?;
        }
        attempt.tls_ms = Some(now.elapsed().as_millis() as u64);
        attempt.onward =
            onward.and_then(|probe| probe.after(net, attempt.device.as_deref(), deadline));
        if kind == Check::Online {
            use tungstenite::{Error, HandshakeError};
            let url = format!("wss://{host}:{port}/cmsocket/");
            let (mut client, response) =
                tungstenite::client(url.as_str(), stream).map_err(|err| match err {
                    HandshakeError::Failure(Error::Io(e)) => Failure::transport(e),
                    HandshakeError::Failure(Error::Http(r)) => Failure::Status(r.status().as_u16()),
                    HandshakeError::Interrupted(_) => Failure::Timeout,
                    _ => Failure::Protocol,
                })?;
            let _ = client.close(None);
            if response.status() != 101 {
                return Err(Failure::Protocol);
            }
            return Ok(101);
        }
        let t = Instant::now();
        let result = http(&mut stream, host, kind, method, &mut attempt.http_sent);
        attempt.http_ms = Some(t.elapsed().as_millis() as u64);
        if method == Method::SteamDirect {
            let socket = socket2::SockRef::from(&stream.sock.stream);
            if socket.mark().ok() != Some(net.mark)
                || socket.device().ok().flatten().as_deref() != Some(dev.as_bytes())
                || net.interface(&socket).as_deref() != Some(&dev)
                || net.check(&socket, ip)? != dev
            {
                return Err(Failure::Route);
            }
        }
        result
    }
}

/// Exactly one authenticated HEAD to the selected SteamPipe address.
/// The server name and the certificate always belong to the same host.
pub(crate) fn steam_head(
    net: &Network,
    host: &str,
    ip: std::net::Ipv4Addr,
    deadline: Instant,
) -> Result<u16, Failure> {
    if !crate::downloads::wire::content(host) {
        return Err(Failure::Protocol);
    }
    Endpoint {
        net,
        host,
        ip,
        port: 443,
        kind: Check::Content,
    }
    .request(
        Method::SteamDirect,
        false,
        deadline,
        &mut Attempt::new(host),
    )
}

pub fn service(
    net: &Network,
    service: &Service,
    deadline: Instant,
    observe_exit: bool,
) -> ResultRow {
    let mut row = ResultRow::new(service.check);
    for (host, port) in &service.targets {
        let start = Instant::now();
        let limit = deadline.min(start + Duration::from_millis(5600));
        let target = format!("{host}:{port}");
        let mut a = Attempt::new(&target);
        let lookup = dns::lookup(net, host, limit, &mut a);
        a.dns_ms = Some(start.elapsed().as_millis() as u64);
        let result = match lookup {
            Ok(ip) => {
                let site = Endpoint {
                    net,
                    host,
                    ip,
                    port: *port,
                    kind: service.check,
                };
                let head = site.request(Method::Head, observe_exit, limit, &mut a);
                a.finish(start, head);
                // No DNS lookup, redirect, body processing or automatic retry.
                // Recheck the mark, route and certificate on the second socket.
                if let Some(first) = a.device.as_deref().filter(|_| {
                    service.compare_get && service.check == Check::Site && a.permits_comparison()
                }) {
                    let t = Instant::now();
                    let mut next = Attempt::new(&target);
                    let result = site.request(
                        Method::Get(first),
                        false,
                        deadline.min(t + Duration::from_millis(4800)),
                        &mut next,
                    );
                    next.finish(t, result);
                    row.get = Some(next);
                }
                head
            }
            Err(why) => {
                a.finish(start, Err(why));
                Err(why)
            }
        };
        row.attempts.push(a);
        if !result.is_err_and(Failure::retry) || Instant::now() >= deadline {
            break;
        }
    }
    row
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headers_are_bounded() {
        assert_eq!(
            headers(&mut &b"HTTP/1.1 200 OK\r\nX-a: a\r\n\r\n"[..]),
            Ok(200)
        );
        for v in [
            &b"random\r\n\r\n"[..],
            &[b'x'; 17000][..],
            &b"HTTP/1.1 200 OK\r\n"[..],
        ] {
            assert_eq!(headers(&mut &v[..]), Err(Failure::Protocol));
        }
    }
    struct Wire<'a> {
        input: &'a [u8],
        sent: Vec<u8>,
        limit: usize,
    }
    impl Read for Wire<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let count = buf.len().min(self.limit);
            self.input.read(&mut buf[..count])
        }
    }
    impl Write for Wire<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn one_fixed_root_request_without_cookies_redirect_or_body_handling() {
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/\r\nSet-Cookie: id=private\r\nContent-Length: 40000\r\n\r\n";
        let bytes = [&redirect[..], &[b'X'; 40000]].concat();
        for (verb, m) in [("HEAD", Method::Head), ("GET", Method::Get("lan0"))] {
            let mut socket = Wire {
                input: &bytes,
                sent: vec![],
                limit: 1024,
            };
            let mut sent = false;
            assert_eq!(
                http(&mut socket, "example.org", Check::Site, m, &mut sent),
                Ok(302)
            );
            assert!(sent);
            assert_eq!(
                socket.sent,
                format!("{verb} / HTTP/1.1\r\nHost: example.org\r\nConnection: close\r\n\r\n")
                    .as_bytes()
            );
            assert!(socket.input.len() >= bytes.len() - 1024);
        }
    }
    #[test]
    fn fragmented_headers_and_informational_responses() {
        let input=b"HTTP/1.1 103 Early Hints\r\nLink: <a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 418 Reply\r\nX-Trace: t\r\n\r\n";
        for limit in 1..=input.len() {
            let mut wire = Wire {
                input,
                sent: vec![],
                limit,
            };
            assert_eq!(
                http(
                    &mut wire,
                    "example.org",
                    Check::Site,
                    Method::Head,
                    &mut false
                ),
                Err(Failure::Status(418))
            );
        }
        for invalid in [
            b"HTTP/1.1 103 Early Hints\r\n\r\n".as_slice(),
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
            b"HTTP/1.1 600 Invalid status\r\n\r\n",
            b"HTTP/1.1 099 Invalid status\r\n\r\n",
            b"HTTP/1.1 103 Hi\r\n\r\ngarbage\r\n\r\n",
        ] {
            assert_eq!(headers(&mut &invalid[..]), Err(Failure::Protocol));
        }
        let huge = [
            b"HTTP/1.1 103 Hi\r\n\r\n".repeat(900),
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        ]
        .concat();
        assert_eq!(headers(&mut &huge[..]), Err(Failure::Protocol));
    }

    #[test]
    fn get_requires_the_previous_first_interface() {
        let m = Method::Get("tun0");
        assert_eq!(m.check_device(None), Err(Failure::Route));
        assert_eq!(m.check_device(Some("tun1")), Err(Failure::Route));
        assert_eq!(m.check_device(Some("tun0")), Ok(()));
        assert_eq!(Method::Head.check_device(None), Ok(()));
    }

    #[test]
    fn explicit_denials_never_trigger_retries() {
        for e in [
            Failure::Status(403),
            Failure::Status(401),
            Failure::Status(429),
            Failure::Protocol,
            Failure::Tls,
            Failure::Private,
        ] {
            assert!(!e.retry())
        }
    }
}
