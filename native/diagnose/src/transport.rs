//! Only a HEAD request or a validated WebSocket upgrade. No redirects,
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

struct Timed {
    stream: TcpStream,
    deadline: Instant,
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
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
fn config() -> Arc<ClientConfig> {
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
fn headers(stream: &mut impl Read) -> Result<u16, Failure> {
    let mut buf = [0u8; 16384];
    let mut used = 0;
    while used < buf.len() {
        let n = stream.read(&mut buf[used..]).map_err(Failure::transport)?;
        if n == 0 {
            break;
        }
        let start = used.saturating_sub(3);
        used += n;
        if buf[start..used].windows(4).any(|s| s == b"\r\n\r\n") {
            let mut fields = [httparse::EMPTY_HEADER; 96];
            let mut reply = httparse::Response::new(&mut fields);
            if reply.parse(&buf[..used]).is_ok_and(|s| s.is_complete()) {
                return reply.code.ok_or(Failure::Protocol);
            }
            break;
        }
    }
    Err(Failure::Protocol)
}
fn request(
    net: &Network,
    kind: Check,
    host: &str,
    port: u16,
    deadline: Instant,
    attempt: &mut Attempt,
) -> Result<u16, Failure> {
    let t = Instant::now();
    let result = dns::lookup(net, host, deadline, attempt);
    attempt.dns_ms = Some(t.elapsed().as_millis() as u64);
    let ip = result?;
    attempt.resolved = true;
    attempt.device = None;
    let s = net.socket(false)?;
    net.check(&s, ip)?;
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
    write!(
        stream,
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .map_err(Failure::transport)?;
    stream.flush().map_err(Failure::transport)?;
    let code = headers(&mut stream)?;
    if (200..300).contains(&code)
        || (kind != Check::Content && matches!(code, 301 | 302 | 303 | 307 | 308))
    {
        Ok(code)
    } else {
        Err(Failure::Status(code))
    }
}
pub fn service(net: &Network, service: &Service, deadline: Instant) -> ResultRow {
    let mut row = ResultRow::new(service.check);
    for (host, port) in &service.targets {
        let start = Instant::now();
        let mut a = Attempt::new(&format!("{host}:{port}"));
        let result = request(
            net,
            service.check,
            host,
            *port,
            deadline.min(start + Duration::from_millis(5600)),
            &mut a,
        );
        a.finish(start, result);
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
