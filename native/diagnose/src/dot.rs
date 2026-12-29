//! Local DNS over authenticated TLS for the marked direct route.
//! No upstream hostname resolution, proxy environment or plain fallback.
//! A bounded direct pool reuses recently active TLS connections across workers.
//! The workers sleep on sockets/channels when idle. Queries are never logged.
use crate::{
    assignments,
    transport::{self, Timed},
};
use rustls::{pki_types::ServerName, ClientConnection, StreamOwned};
use simple_dns::{Packet, PacketFlag, OPCODE};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

#[path = "happ.rs"]
pub(crate) mod happ;
#[path = "dot_pool.rs"]
mod upstream;
use upstream::Upstreams;
pub(crate) use upstream::{until as attempt_until, SERVERS};

pub const STUB: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 56);
const MAX: usize = 4096;
const DIRECT_WORKERS: usize = 8;
const BUDGET: Duration = Duration::from_millis(2900);
pub(crate) type Secure = StreamOwned<ClientConnection, Timed>;

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn remaining(end: Instant) -> io::Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|v| !v.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

#[derive(Clone)]
struct Settings {
    adapter: bool,
    split: Option<Arc<happ::Names>>,
    iface: String,
    mark: u32,
}
impl Settings {
    fn read() -> io::Result<Self> {
        let fields = assignments::parse(&fs::read_to_string("/etc/novpn.conf")?)?;
        let iface = fs::read_to_string("/run/novpn/iface")?.trim().to_string();
        let policy = crate::dns_policy::DnsPolicy::parse(&fields)?;
        let raw = fields.get("MARK").map(String::as_str).unwrap_or("0x2024");
        let mark = raw
            .strip_prefix("0x")
            .map_or_else(|| raw.parse::<u32>(), |s| u32::from_str_radix(s, 16))
            .map_err(|_| bad())?;
        let live: serde_json::Value = serde_json::from_slice(&fs::read("/run/novpn/policy.json")?)?;
        let current = live["MARK"].as_str().ok_or_else(bad)?;
        let current = current
            .strip_prefix("0x")
            .map_or_else(|| current.parse::<u32>(), |s| u32::from_str_radix(s, 16))
            .map_err(|_| bad())?;
        let runtime = fs::read_to_string("/run/novpn/dns.conf")?;
        if current != mark
            || mark == 0
            || !assignments::iface(&iface)
            || iface == "lo"
            || !policy.secure()
            || !policy.runtime_matches(&runtime, &iface, raw)
        {
            return Err(bad());
        }
        let split = if policy.happ {
            Some(Arc::new(happ::Names::read(&fields, &runtime)?))
        } else {
            None
        };
        Ok(Self {
            iface,
            split,
            mark,
            adapter: policy.adapter,
        })
    }
    fn socket(&self) -> io::Result<Socket> {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        s.bind_device(Some(self.iface.as_bytes()))?;
        s.set_mark(self.mark)?;
        // Only this private upstream TCP connection. On restart, close it
        // while it still owns its device and mark. A detached closing TCP
        // state may otherwise cause an unmarked kernel reset on a new path.
        // Accepted resolver requests are read in full before a stream is
        // returned to the worker or discarded.
        s.set_linger(Some(Duration::ZERO))?;
        if s.mark()? != self.mark || s.device()?.as_deref() != Some(self.iface.as_bytes()) {
            return Err(bad());
        }
        Ok(s)
    }
}

pub(crate) fn connect(s: Socket, ip: Ipv4Addr, end: Instant) -> io::Result<Secure> {
    let identity = upstream::tls_name(ip).ok_or_else(bad)?;
    let dest = SocketAddr::from((ip, 853));
    s.connect_timeout(&dest.into(), remaining(end)?)?;
    let session = ClientConnection::new(
        transport::config(),
        ServerName::try_from(identity).map_err(|_| bad())?,
    )
    .map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(
        session,
        Timed {
            stream: TcpStream::from(s),
            deadline: end,
        },
    );
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(tls)
}
fn frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let len = u16::try_from(body.len()).map_err(|_| bad())?;
    // Keep length and query in a single TLS write.
    let mut bytes = Vec::with_capacity(body.len() + 2);
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(body);
    stream.write_all(&bytes)?;
    stream.flush()
}
fn receive(stream: &mut impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut pair = [0; 2];
    stream.read_exact(&mut pair)?;
    let len = usize::from(u16::from_be_bytes(pair));
    if !(12..=limit).contains(&len) {
        return Err(bad());
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body)?;
    Ok(body)
}

// A single plain Internet question, optionally with one EDNS OPT.
// Do not forward unqualified names, common local suffixes, client subnet,
// zone transfers, compression pointers or opaque trailing bytes.
fn request_limit(raw: &[u8]) -> Option<usize> {
    question(raw).map(|p| p.0)
}
fn question(raw: &[u8]) -> Option<(usize, String)> {
    if !(17..=MAX).contains(&raw.len())
        || raw[2] & 0xfe != 0
        || raw[3] & 0xcf != 0
        || raw[4..10] != [0, 1, 0, 0, 0, 0]
        || raw[10] != 0
        || raw[11] > 1
    {
        return None;
    }
    let mut i = 12;
    loop {
        let n = usize::from(*raw.get(i)?);
        i += 1;
        if n == 0 {
            break;
        }
        if n > 63
            || i + n >= 267
            || !raw
                .get(i..i + n)?
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return None;
        }
        i += n;
    }
    let qt = u16::from_be_bytes(raw.get(i..i + 2)?.try_into().ok()?);
    if matches!(qt, 0 | 41 | 249..=254 | 65535) || raw.get(i + 2..i + 4)? != [0, 1] {
        return None;
    }
    i += 4;
    let limit = if raw[11] == 0 {
        if i != raw.len() {
            return None;
        }
        512
    } else {
        let opt = raw.get(i..)?;
        if opt.len() < 11
            || opt[..3] != [0, 0, 41]
            || opt[5..7] != [0, 0]
            || usize::from(u16::from_be_bytes([opt[9], opt[10]])) != opt.len() - 11
        {
            return None;
        }
        let mut extras = &opt[11..];
        while !extras.is_empty() {
            if extras.len() < 4 || extras[..2] == [0, 8] {
                return None;
            }
            let n = usize::from(u16::from_be_bytes([extras[2], extras[3]]));
            extras = extras.get(4 + n..)?;
        }
        usize::from(u16::from_be_bytes([opt[3], opt[4]])).clamp(512, 1232)
    };
    let p = Packet::parse(raw).ok()?;
    let [q] = p.questions.as_slice() else {
        return None;
    };
    let name = q
        .qname
        .to_string()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (name.len() <= 253
        && name.contains('.')
        && ![
            "localhost",
            "local",
            "localdomain",
            "lan",
            "home",
            "corp",
            "home.arpa",
            "ts.net",
            "in-addr.arpa",
            "ip6.arpa",
            "internal",
            "onion",
        ]
        .iter()
        .any(|suffix| {
            name == *suffix || name.strip_suffix(suffix).is_some_and(|s| s.ends_with('.'))
        }))
    .then_some((limit, name))
}
fn matches_answer(query: &[u8], answer: &[u8]) -> bool {
    let (Ok(q), Ok(a)) = (Packet::parse(query), Packet::parse(answer)) else {
        return false;
    };
    a.has_flags(PacketFlag::RESPONSE)
        && a.opcode() == OPCODE::StandardQuery
        && !a.has_flags(PacketFlag::TRUNCATION)
        && q.id() == a.id()
        && q.questions.len() == 1
        && a.questions.len() == 1
        && q.questions[0].qname == a.questions[0].qname
        && q.questions[0].qtype == a.questions[0].qtype
        && q.questions[0].qclass == a.questions[0].qclass
}
fn reply(raw: &[u8], code: u8, truncated: bool) -> Vec<u8> {
    let mut out = vec![0; 12];
    if raw.len() >= 12 {
        out[..2].copy_from_slice(&raw[..2]);
        out[2] = 0x80 | (raw[2] & 1) | if truncated { 2 } else { 0 };
        out[3] = 0x80 | code;
        // Only echo a complete plain question. No EDNS or response data.
        let mut i = 12;
        while let Some(&size) = raw.get(i) {
            i += 1;
            if size == 0 {
                if i + 4 <= raw.len() && i <= 267 {
                    out[5] = 1;
                    out.extend_from_slice(&raw[12..i + 4]);
                }
                break;
            }
            if size > 63 || i > 267 {
                break;
            }
            i += usize::from(size);
        }
    }
    out
}
pub(crate) fn exchange(tls: &mut Secure, request: &[u8], end: Instant) -> io::Result<Vec<u8>> {
    tls.sock.deadline = end;
    frame(tls, request)?;
    let body = receive(tls, 65535)?;
    if !matches_answer(request, &body) {
        return Err(bad());
    }
    Ok(body)
}

// One pool per immutable direct configuration. Never shared with the
// tunnel resolver or between service generations. An active stream is
// owned by a single request. No lock is held during network operations.
struct DirectPool<T> {
    idle: Mutex<Vec<(usize, T)>>,
    health: Upstreams<()>,
}
impl<T> DirectPool<T> {
    fn new() -> Self {
        Self {
            idle: Mutex::new(Vec::with_capacity(DIRECT_WORKERS)),
            health: Upstreams::new(),
        }
    }
    fn take(&self) -> Option<(usize, T)> {
        self.idle.lock().unwrap().pop()
    }
    fn save(&self, server: usize, stream: T) {
        let mut idle = self.idle.lock().unwrap();
        if idle.len() < DIRECT_WORKERS {
            idle.push((server, stream));
        }
    }
}
fn after_reuse_error(server: usize, cause: io::ErrorKind) -> usize {
    use io::ErrorKind::*;
    match cause {
        // The peer retiring an idle connection says nothing about a new one.
        UnexpectedEof | BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected => server,
        _ => server ^ 1,
    }
}
struct Relay {
    config: Settings,
    pool: Arc<DirectPool<Box<Secure>>>,
}
impl Relay {
    fn fresh(&self, server: usize, end: Instant) -> io::Result<Box<Secure>> {
        let socket = self.config.socket()?;
        // The first short DNS frame can follow the final handshake record
        // immediately, even when the peer delays its acknowledgement.
        socket.set_tcp_nodelay(true)?;
        connect(socket, SERVERS[server], end).map(Box::new)
    }
    fn answer(&mut self, query: &[u8], end: Instant) -> Vec<u8> {
        let cap = Duration::from_millis(1400);
        let at = Instant::now();
        if at >= end {
            return reply(query, 2, false);
        }
        let mut defer = None;
        if let Some((server, mut tls)) = self
            .pool
            .take()
            .filter(|(slot, _)| self.pool.health.may_reuse((), *slot, at))
        {
            match exchange(
                &mut tls,
                query,
                upstream::until(at, end, cap, SERVERS.len() + 1),
            ) {
                Ok(body) => {
                    // A working standard stream on another worker cancels
                    // the filtered fallback as soon as it answers again.
                    self.pool.health.observe((), server, at, true);
                    self.pool.save(server, tls);
                    return body;
                }
                Err(e) if after_reuse_error(server, e.kind()) != server => {
                    self.pool.health.observe((), server, at, false);
                    defer = Some(server);
                }
                Err(_) => {}
            }
        }
        let order = self.pool.health.order((), Instant::now(), defer);
        for (offset, server) in order.into_iter().enumerate() {
            let at = Instant::now();
            let until = upstream::until(at, end, cap, SERVERS.len() - offset);
            if at >= until {
                break;
            }
            if let Ok(mut tls) = self.fresh(server, until) {
                if let Ok(body) = exchange(&mut tls, query, until) {
                    self.pool.health.observe((), server, at, true);
                    self.pool.save(server, tls);
                    return body;
                }
            }
            self.pool.health.observe((), server, at, false);
        }
        reply(query, 2, false)
    }
}
enum Job {
    Datagram(Arc<UdpSocket>, SocketAddr, Vec<u8>),
    Stream(TcpStream),
}
fn handle(job: Job, end: Instant, relay: &mut Relay) -> io::Result<()> {
    remaining(end)?;
    match job {
        Job::Datagram(udp, peer, q) => {
            let Some(cap) = request_limit(&q) else {
                udp.send_to(&reply(&q, 5, false), peer)?;
                return Ok(());
            };
            let mut answer = relay.answer(&q, end);
            // UDP clients can repeat via TCP when the reply does not fit.
            if answer.len() > cap {
                answer = reply(&q, 0, true);
            }
            udp.send_to(&answer, peer)?;
        }
        Job::Stream(stream) => {
            let mut timed = Timed {
                stream,
                deadline: end,
            };
            for _ in 0..8 {
                let query = receive(&mut timed, MAX)?;
                let body = if request_limit(&query).is_some() {
                    relay.answer(&query, end)
                } else {
                    reply(&query, 5, false)
                };
                frame(&mut timed, &body)?;
            }
        }
    }
    Ok(())
}
pub fn serve() -> io::Result<()> {
    if !crate::measure::user()
        || !fs::read_to_string("/proc/self/cgroup")?
            .lines()
            .any(|line| line.ends_with("/novpn-dns.service"))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let cfg = Settings::read()?;
    // Check device binding and mark capability without sending a packet.
    cfg.socket()?;
    if let Some(names) = cfg.split.clone() {
        return happ::serve(cfg, names);
    }
    // Reserve all endpoints before processing a single query. Separate
    // loopback addresses keep the marked-only resolver private.
    let mut addrs = vec![SocketAddr::from((STUB, 53))];
    if cfg.adapter {
        addrs.push(SocketAddr::from((Ipv4Addr::new(127, 0, 0, 58), 535)));
        addrs.push(SocketAddr::from((Ipv6Addr::LOCALHOST, 535)));
    }
    let listeners = addrs
        .into_iter()
        .map(|addr| Ok((TcpListener::bind(addr)?, Arc::new(UdpSocket::bind(addr)?))))
        .collect::<io::Result<Vec<_>>>()?;
    let (tx, rx) = mpsc::sync_channel::<(Job, Instant)>(64);
    let inbox = Arc::new(Mutex::new(rx));
    let pool = Arc::new(DirectPool::new());
    for _ in 0..DIRECT_WORKERS {
        let q = inbox.clone();
        let conf = cfg.clone();
        let pool = pool.clone();

        thread::Builder::new()
            .name("dns-tls".into())
            .spawn(move || {
                let mut relay = Relay { config: conf, pool };
                loop {
                    let job = match q.lock() {
                        Ok(g) => g.recv(),
                        Err(_) => return,
                    };
                    let Ok((job, end)) = job else { return };
                    let _ = handle(job, end, &mut relay);
                }
            })?;
    }
    // One fixed worker pool for all listeners. There is no timer, monitor
    // or query per application. The original socket remains the main loop.
    let mut listeners = listeners.into_iter().peekable();
    while let Some((tcp, udp)) = listeners.next() {
        let send = tx.clone();
        thread::Builder::new()
            .name("dns-tcp".into())
            .spawn(move || {
                for item in tcp.incoming() {
                    match item {
                        Ok(s) if s.peer_addr().is_ok_and(|p| p.ip().is_loopback()) => {
                            let _ = send.try_send((Job::Stream(s), Instant::now() + BUDGET));
                        }
                        Ok(_) => {}
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                            ) => {}
                        Err(_) => std::process::exit(1),
                    }
                }
            })?;
        if listeners.peek().is_none() {
            return datagrams(udp, tx);
        }
        let send = tx.clone();
        thread::Builder::new()
            .name("dns-udp".into())
            .spawn(move || {
                if datagrams(udp, send).is_err() {
                    std::process::exit(1)
                }
            })?;
    }
    Err(bad())
}
fn datagrams(udp: Arc<UdpSocket>, tx: mpsc::SyncSender<(Job, Instant)>) -> io::Result<()> {
    let mut buf = [0u8; MAX + 1];
    loop {
        let (n, peer) = udp.recv_from(&mut buf)?;
        if !(12..=MAX).contains(&n) || !peer.ip().is_loopback() {
            continue;
        }
        if tx
            .try_send((
                Job::Datagram(udp.clone(), peer, buf[..n].to_vec()),
                Instant::now() + BUDGET,
            ))
            .is_err()
        {
            let _ = udp.send_to(&reply(&buf[..n], 2, false), peer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_reuse_is_exclusive_recent_first_and_local() {
        let first = DirectPool::new();
        let other = DirectPool::<u32>::new();
        first.save(0, 10);
        first.save(1, 11);
        assert_eq!(other.take(), None);
        let last = first.take().unwrap();
        assert_eq!(last, (1, 11));
        assert_eq!(first.take(), Some((0, 10)));
        assert_eq!(first.take(), None);
        first.save(last.0, last.1);
        assert_eq!(first.take(), Some(last));
    }
    #[test]
    fn direct_reuse_limit() {
        let pool = DirectPool::new();
        for id in 0..DIRECT_WORKERS + 3 {
            pool.save(0, id);
        }
        for id in (0..DIRECT_WORKERS).rev() {
            assert_eq!(pool.take(), Some((0, id)));
        }
        assert_eq!(pool.take(), None);
    }
    #[test]
    fn direct_reuse_does_not_skip_the_only_reachable_server() {
        use io::ErrorKind::*;
        for id in 0..SERVERS.len() {
            for kind in [
                UnexpectedEof,
                ConnectionReset,
                BrokenPipe,
                NotConnected,
                ConnectionAborted,
            ] {
                assert_eq!(after_reuse_error(id, kind), id);
            }
            for kind in [TimedOut, InvalidData, WouldBlock] {
                assert_eq!(after_reuse_error(id, kind), id ^ 1);
            }
        }
    }
    fn question(name: &str) -> Vec<u8> {
        let mut data = vec![0x45, 0x55, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in name.split('.') {
            data.push(part.len() as u8);
            data.extend_from_slice(part.as_bytes());
        }
        data.extend([0, 0, 1, 0, 1]);
        data
    }

    #[test]
    fn bounded_public_questions_only() {
        let q = question("www.example.com");
        assert_eq!(request_limit(&q), Some(512));
        assert_eq!(request_limit(&question("_sip._tcp.example.org")), Some(512));
        for n in [
            "internal",
            "host",
            "x.home.arpa",
            "a.local",
            "x.LOCALHOST",
            "a.internal",
            "a.Lan",
            "x.onion",
            "a.TS.net",
            "1.0.0.127.in-addr.arpa",
            "a.ip6.arpa",
            "x\\y.example",
            "a b.test",
            "a..test",
        ] {
            assert_eq!(request_limit(&question(n)), None, "{n}");
        }
        for i in 0..q.len() {
            assert_eq!(request_limit(&q[..i]), None);
        }
        for (off, value) in [
            (2, 129),
            (3, 2),
            (5, 2),
            (7, 1),
            (11, 1),
            (12, 192),
            (q.len() - 1, 3),
            (q.len() - 3, 252),
        ] {
            let mut bad = q.clone();
            bad[off] = value;
            assert_eq!(request_limit(&bad), None, "{off}");
        }
        let mut trailing = q.clone();
        trailing.push(0);
        assert_eq!(request_limit(&trailing), None);
    }
    #[test]
    fn respect_edns_size_and_refuse_subnet() {
        for (size, cap) in [(100u16, 512), (780, 780), (4096, 1232)] {
            let mut q = question("example.org");
            q[11] = 1;
            q.extend([0, 0, 41]);
            q.extend(size.to_be_bytes());
            q.extend([0, 0, 0x80, 0, 0, 0]);
            assert_eq!(request_limit(&q), Some(cap));
            *q.last_mut().unwrap() = 8;
            q.extend([0, 8, 0, 4, 0, 1, 0, 0]);
            assert_eq!(request_limit(&q), None);
        }
    }
    #[test]
    fn responses_match_question_class_id_and_truncation() {
        let q = question("example.org");
        let answer = reply(&q, 0, false);
        assert!(matches_answer(&q, &answer));
        for rcode in [0, 2, 3, 5] {
            assert!(matches_answer(&q, &reply(&q, rcode, false)));
        }
        let truncated = reply(&q, 0, true);
        assert!(!matches_answer(&q, &truncated));
        assert_eq!(truncated[2] & 0x82, 0x82);
        assert!(!matches_answer(
            &q,
            &reply(&question("example.net"), 0, false)
        ));
        for (off, value) in [
            (0, 33),
            (2, 1),
            (2, 0x89),
            (answer.len() - 1, 3),
            (answer.len() - 3, 28),
        ] {
            let mut bad = answer.clone();
            bad[off] = value;
            assert!(!matches_answer(&q, &bad));
        }
        assert_eq!(reply(&q, 2, false)[3] & 0xf, 2);
        assert_eq!(reply(&q, 5, false)[3] & 0xf, 5);
    }
    #[test]
    fn tcp_frames_are_bounded_and_complete() {
        let q = question("example.org");
        let mut bytes = Vec::new();
        frame(&mut bytes, &q).unwrap();
        assert_eq!(receive(&mut &bytes[..], q.len()).unwrap(), q);
        assert!(receive(&mut &bytes[..], q.len() - 1).is_err());
        assert!(receive(&mut &bytes[..bytes.len() - 1], MAX).is_err());
        assert!(receive(&mut &[0u8, 0][..], MAX).is_err());
        assert!(frame(&mut Vec::new(), &vec![0; 65536]).is_err());
        assert!(remaining(Instant::now() - Duration::from_secs(1)).is_err());
    }
}
