//! Small, anonymous preflight transactions only. Nothing here authenticates a
//! user or changes a route. All public probes run with the client's privileges.
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket},
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Dns,
    Timeout,
    Network,
    Identity,
    Protocol,
    Status(u16),
}
pub type Outcome<T> = Result<T, Failure>;
impl Failure {
    pub fn transient(self) -> bool {
        matches!(self, Self::Timeout | Self::Network)
    }
    pub fn label(self) -> String {
        match self {
            Self::Dns => "dns".into(),
            Self::Timeout => "timeout".into(),
            Self::Network => "transport".into(),
            Self::Identity => "tls-verification".into(),
            Self::Protocol => "protocol".into(),
            Self::Status(code) => format!("http-{code}"),
        }
    }
}
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        use io::ErrorKind::*;
        match e.kind() {
            TimedOut | WouldBlock => Self::Timeout,
            InvalidData => Self::Identity,
            ConnectionRefused | ConnectionAborted | ConnectionReset | NotConnected | BrokenPipe
            | HostUnreachable | NetworkUnreachable | NetworkDown | UnexpectedEof
            | AddrNotAvailable => Self::Network,
            _ => Self::Protocol,
        }
    }
}

pub fn alias(a: Ipv4Addr) -> bool {
    let n = u32::from(a).wrapping_sub(u32::from(Ipv4Addr::new(198, 18, 96, 0)));
    (1..=2046).contains(&n)
}
pub use crate::wire::public;
// Never connect to a private address or let an unexpected ordinary A record
// turn a SteamPipe probe into a successful test through the wrong interface.
pub fn lookup(name: &str, cdn: bool) -> Outcome<Ipv4Addr> {
    let mut addrs = (name, 443).to_socket_addrs().map_err(|_| Failure::Dns)?;
    addrs
        .find_map(|a| match a {
            SocketAddr::V4(a) if if cdn { alias(*a.ip()) } else { public(*a.ip()) } => {
                Some(*a.ip())
            }
            _ => None,
        })
        .ok_or(Failure::Dns)
}
struct Timed {
    socket: TcpStream,
    until: Instant,
}
impl Timed {
    fn left(&self) -> io::Result<Duration> {
        self.until
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.left()?))?;
        self.socket.read(buf)
    }
}
impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.left()?))?;
        self.socket.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
fn tls(
    host: &str,
    addr: Ipv4Addr,
    port: u16,
    limit: Duration,
) -> Outcome<StreamOwned<ClientConnection, Timed>> {
    static TLS: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let config = TLS.get_or_init(|| {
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
    });
    let server = ServerName::try_from(host.to_string()).map_err(|_| Failure::Identity)?;
    let conn = ClientConnection::new(config.clone(), server).map_err(|_| Failure::Identity)?;
    let until = Instant::now() + limit;
    let socket =
        TcpStream::connect_timeout(&(addr, port).into(), limit.min(Duration::from_millis(2100)))?;
    socket.set_nodelay(true)?;
    let mut stream = StreamOwned::new(conn, Timed { socket, until });
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(stream)
}
fn response_code(reader: &mut impl Read) -> Outcome<u16> {
    let mut buf = [0u8; 16 * 1024];
    let mut used = 0;
    while used < buf.len() {
        let n = reader.read(&mut buf[used..])?;
        if n == 0 {
            return Err(Failure::Protocol);
        }
        used += n;
        if buf[..used].windows(4).any(|s| s == b"\r\n\r\n") {
            let mut headers = [httparse::EMPTY_HEADER; 96];
            let mut response = httparse::Response::new(&mut headers);
            if response.parse(&buf[..used]).is_ok_and(|s| s.is_complete()) {
                return response.code.ok_or(Failure::Protocol);
            }
            return Err(Failure::Protocol);
        }
    }
    Err(Failure::Protocol)
}
pub fn head(host: &str, addr: Ipv4Addr, limit: Duration, allow_redirect: bool) -> Outcome<u16> {
    let mut s = tls(host, addr, 443, limit)?;
    write!(
        s,
        "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ConnectionCheck/1\r\nConnection: close\r\n\r\n"
    )?;
    s.flush()?;
    let code = response_code(&mut s)?;
    if (200..300).contains(&code) || (allow_redirect && matches!(code, 301 | 302 | 303 | 307 | 308))
    {
        Ok(code)
    } else {
        Err(Failure::Status(code))
    }
}
pub fn websocket(host: &str, port: u16) -> Outcome<u16> {
    use tungstenite::{Error, HandshakeError};
    let ip = lookup(host, false)?;
    let s = tls(host, ip, port, Duration::from_secs(5))?;
    let url = format!("wss://{host}:{port}/cmsocket/");
    let (mut client, response) = tungstenite::client(url.as_str(), s).map_err(|e| match e {
        HandshakeError::Failure(Error::Io(e)) => Failure::from(e),
        HandshakeError::Interrupted(_) => Failure::Timeout,
        HandshakeError::Failure(Error::Http(r)) => Failure::Status(r.status().as_u16()),
        _ => Failure::Protocol,
    })?;
    if response.status() != 101 {
        return Err(Failure::Protocol);
    }
    // No application messages, tokens, cookies or game data.
    let _ = client.close(None);
    Ok(101)
}

// A standard unauthenticated STUN Binding request. Validate the response
// type, transaction and shape without parsing or keeping the mapped address.
fn stun_reply(data: &[u8], request: &[u8; 20]) -> Outcome<()> {
    if data.len() < 20
        || data[4..20] != request[4..20]
        || data[..2] != [1, 1]
        || usize::from(u16::from_be_bytes([data[2], data[3]])) + 20 != data.len()
    {
        return Err(Failure::Protocol);
    }
    let mut rest = &data[20..];
    let mut found = false;
    while rest.len() >= 4 {
        let attr = u16::from_be_bytes([rest[0], rest[1]]);
        let size = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if size.next_multiple_of(4) + 4 > rest.len() {
            return Err(Failure::Protocol);
        }
        if matches!(attr, 1 | 0x20) {
            if size != 8 || rest[4..6] != [0, 1] {
                return Err(Failure::Protocol);
            }
            found = true;
        }
        rest = &rest[4 + size.next_multiple_of(4)..];
    }
    if found && rest.is_empty() {
        Ok(())
    } else {
        Err(Failure::Protocol)
    }
}
pub fn udp(ip: Ipv4Addr, timeout: Duration) -> Outcome<()> {
    if !public(ip) {
        return Err(Failure::Dns);
    }
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect((ip, 3478))?;
    socket.set_read_timeout(Some(timeout))?;
    let mut packet = [0u8; 20];
    packet[..8].copy_from_slice(&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
    File::open("/dev/urandom")?.read_exact(&mut packet[8..])?;
    // A locally dropped datagram may return EPERM before a read is
    // possible. This is a path failure, not a malformed server response.
    socket.send(&packet).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            Failure::Network
        } else {
            Failure::from(e)
        }
    })?;
    let mut response = [0u8; 1536];
    let n = socket.recv(&mut response)?;
    stun_reply(&response[..n], &packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        for ip in ["198.18.96.1", "198.18.103.254"] {
            assert!(alias(ip.parse().unwrap()));
        }
        for ip in [
            "198.18.96.0",
            "198.18.103.255",
            "198.18.104.1",
            "192.0.2.2",
            "127.0.0.1",
        ] {
            let a = ip.parse().unwrap();
            assert!(!alias(a));
            assert!(!public(a));
        }
    }
    #[test]
    fn http_headers() {
        assert_eq!(
            response_code(&mut &b"HTTP/1.1 200 OK\r\nX: hi\r\n\r\n"[..]),
            Ok(200)
        );
        assert_eq!(
            response_code(&mut &b"HTTP/1.1 200 OK\r\n"[..]),
            Err(Failure::Protocol)
        );
        assert_eq!(
            response_code(&mut &b"nonsense\r\n\r\n"[..]),
            Err(Failure::Protocol)
        );
        assert_eq!(
            response_code(&mut &[b'a'; 16385][..]),
            Err(Failure::Protocol)
        );
    }
    #[test]
    fn stun_validation() {
        let req = [9; 20];
        let mut reply = vec![1, 1, 0, 12];
        reply.extend_from_slice(&req[4..]);
        reply.extend_from_slice(&[0, 32, 0, 8, 0, 1, 1, 2, 3, 4, 5, 6]);
        assert_eq!(stun_reply(&reply, &req), Ok(()));
        for n in 0..reply.len() {
            assert!(stun_reply(&reply[..n], &req).is_err());
        }
        for pos in [0, 1, 3, 4, 19, 21, 23, 25] {
            let mut wrong = reply.clone();
            wrong[pos] ^= 5;
            assert!(stun_reply(&wrong, &req).is_err());
        }
    }
    #[test]
    fn only_network_failures() {
        for failure in [
            Failure::Identity,
            Failure::Dns,
            Failure::Protocol,
            Failure::Status(401),
            Failure::Status(403),
            Failure::Status(429),
            Failure::Status(503),
        ] {
            assert!(!failure.transient());
        }
    }
}
