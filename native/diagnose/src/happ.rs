//! Opt-in per-question routing. The two paths have separate bounded queues,
//! independent TLS connections and no timer. A device change never replays
//! the original question on the other path. No client names are logged.
use super::*;
#[path = "happ_links.rs"]
mod links;
use crate::dns_tunnels::{Device, Driver};
use links::{Links, Stamp};
use std::collections::{BTreeMap, HashSet};
const TTL: Duration = Duration::from_millis(3650);
const LEG: Duration = Duration::from_millis(2050);
const SLOTS: usize = 48;

#[derive(Default)]
pub(crate) struct Names {
    suffix: HashSet<String>,
    exact: HashSet<String>,
    via: HashSet<String>,
}
impl Names {
    pub(crate) fn read(fields: &BTreeMap<String, String>, runtime: &str) -> io::Result<Self> {
        let raw = fields
            .get("HAPP_DIRECT_DNS")
            .map(String::as_str)
            .unwrap_or("");
        let text = crate::happ_rules::normalize(raw)?;
        if !runtime
            .lines()
            .filter_map(|s| s.strip_prefix("# direct "))
            .eq(text.split_ascii_whitespace())
        {
            return Err(bad());
        }
        let mut out = Self::default();
        for entry in text.split_ascii_whitespace() {
            if let Some(name) = entry.strip_prefix("full:") {
                out.exact.insert(name.to_owned());
            } else {
                out.suffix.insert(entry.to_owned());
            }
        }
        // Root already converted the explicit VPN exceptions to ASCII.
        for n in runtime.lines().filter_map(|s| s.strip_prefix("# via ")) {
            if !crate::happ_rules::valid(n) {
                return Err(bad());
            }
            out.via.insert(n.to_owned());
        }
        Ok(out)
    }
    pub(crate) fn direct(&self, name: &str) -> bool {
        if self.via.contains(name) {
            return false;
        }
        if self.exact.contains(name) {
            return true;
        }
        let mut rest = name;
        loop {
            if self.suffix.contains(rest) {
                return true;
            }
            let Some((_, tail)) = rest.split_once('.') else {
                return false;
            };
            rest = tail;
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum Route {
    Direct,         // NoVPN, a direct DNS name, or an explicitly marked adapter
    Offline,        // an ordinary query without a connected tunnel
    Tunnel(Device), // exact ifindex, not just an interface name reused later
}
fn number(s: &str) -> io::Result<u32> {
    u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).map_err(|_| bad())
}
// An unbound socket serves only as a control descriptor for two read-only
// kernel queries. No subscriptions, timers, packets or cached link state.
static CONTROL: std::sync::OnceLock<Socket> = std::sync::OnceLock::new();
fn link(name: &str) -> io::Result<Option<u32>> {
    use std::os::fd::AsRawFd;
    let fd = CONTROL.get().ok_or_else(bad)?.as_raw_fd();
    // SAFETY: ifreq is a C POD. Zeroing initializes the complete request,
    // including the terminator after the fixed interface name. The kernel
    // writes to the selected union member before it is read below.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (out, ch) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *out = ch as libc::c_char;
    }
    // SAFETY: the live descriptor and uniquely borrowed ifreq outlive the ioctl.
    if unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut req) } < 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(libc::ENODEV) {
            Ok(None)
        } else {
            Err(e)
        };
    }
    // SAFETY: successful SIOCGIFFLAGS initialized ifru_flags.
    if i32::from(unsafe { req.ifr_ifru.ifru_flags }) & libc::IFF_UP == 0 {
        return Ok(None);
    }
    // A disappearance between the two reads is ambiguous; reject this
    // question instead of sending it directly.
    // SAFETY: same descriptor and ifreq. SIOCGIFINDEX sets ifru_ifindex.
    if unsafe { libc::ioctl(fd, libc::SIOCGIFINDEX, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: only read this member on successful SIOCGIFINDEX.
    let idx = unsafe { req.ifr_ifru.ifru_ifindex };
    if idx <= 0 {
        return Err(bad());
    }
    Ok(Some(idx as u32))
}
fn tun_ready(device: Device) -> io::Result<()> {
    let name = device.name.text();
    if link(name)? != Some(device.index) {
        return Err(bad());
    }
    match device.driver {
        Driver::Tun
            if number(&fs::read_to_string(format!(
                "/sys/class/net/{name}/tun_flags"
            ))?)?
                & 3
                == 1 =>
        {
            Ok(())
        }
        Driver::KernelAwg => Ok(()), // live RTM_GETLINK and the output fence also verify the driver
        _ => Err(bad()),
    }
}
fn select(
    direct: bool,
    physical: bool,
    available: impl FnOnce() -> io::Result<Option<Device>>,
) -> io::Result<Route> {
    if physical || direct {
        return Ok(Route::Direct);
    }
    Ok(match available()? {
        None => Route::Offline,
        Some(i) => Route::Tunnel(i),
    })
}
// Enqueued questions and the TLS sessions that serve them must belong
// to the same network generation, including the offline direct path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Ticket {
    route: Route,
    stamp: Stamp,
}
impl Ticket {
    fn choose(links: &Links, direct: bool, explicit: bool) -> io::Result<Self> {
        let stamp = links.stamp(explicit || direct)?;
        let route = select(direct, explicit, || links.selected(stamp))?;
        Ok(Self { route, stamp })
    }
    fn check(self, links: &Links) -> io::Result<()> {
        match self.route {
            Route::Direct => (),
            Route::Offline => (),
            Route::Tunnel(d) if link(d.name.text())? == Some(d.index) => (),
            _ => return Err(bad()),
        }
        links.check(self.stamp)
    }
}
struct Session {
    tls: Secure,
    _wake: Arc<Socket>,
}
impl Session {
    fn open(
        links: &Links,
        stamp: Stamp,
        socket: Socket,
        ip: Ipv4Addr,
        end: Instant,
    ) -> io::Result<Self> {
        let wake = links.track(stamp, &socket)?;
        let tls = connect(socket, ip, end)?;
        Ok(Self { tls, _wake: wake })
    }
}

fn witness(stream: &mut Secure, end: Instant) -> Result<Ipv4Addr, ExchangeError> {
    let mut bytes = [0u8; 2];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(crate::split::reflected(stream, u16::from_be_bytes(bytes), end)?.ok_or_else(bad)?)
}
fn distinct(a: Ipv4Addr, b: Ipv4Addr) -> io::Result<()> {
    if a == b {
        Err(bad())
    } else {
        Ok(())
    }
}
// Only fixed categories and error kinds can reach the journal. Never
// include the question, a peer address or the text of an I/O error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Queue,
    Deadline,
    Link,
    Reuse,
    Bind,
    TunnelTls,
    TunnelProof,
    DirectTls,
    DirectProof,
    Compare,
    Answer,
}
type Fault = (Phase, io::ErrorKind);
impl Phase {
    fn fault(self, e: &io::Error, until: Instant) -> Fault {
        let kind = if e.kind() == io::ErrorKind::WouldBlock
            || (matches!(self, Self::TunnelProof | Self::DirectProof) && Instant::now() >= until)
        {
            io::ErrorKind::TimedOut
        } else {
            e.kind()
        };
        (self, kind)
    }
}
fn retired(fault: Fault) -> bool {
    use io::ErrorKind::*;
    // EOF/reset usually means an idle connection was retired. A timeout
    // can mean the endpoint itself is down. In that case prefer the
    // other address while there is still time to open a TLS connection.
    matches!(
        fault,
        (
            Phase::Reuse,
            UnexpectedEof | BrokenPipe | ConnectionReset | ConnectionAborted | NotConnected
        )
    )
}
fn report_failure(faults: &[Fault]) {
    // Limit bursts even with four busy workers. No timer or idle wakeups.
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let Ok(mut last) = LAST.try_lock() else {
        return;
    };
    let now = Instant::now();
    if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(10)) {
        return;
    }
    *last = Some(now);
    drop(last);
    let _ = writeln!(
        io::stderr().lock(),
        "novpn split DNS tunnel failure {faults:?}"
    );
}

fn tunnel(
    cfg: &Settings,
    links: &Links,
    stamp: Stamp,
    device: Device,
    ip: Ipv4Addr,
    end: Instant,
    phase: &mut Phase,
) -> Result<Session, ExchangeError> {
    tun_ready(device)?;
    let name = device.name.text();
    if cfg.iface == name {
        return Err(bad().into());
    }
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    s.bind_device(Some(name.as_bytes()))?;
    s.set_linger(Some(Duration::ZERO))?;
    if s.mark()? != 0 || s.device()?.as_deref() != Some(name.as_bytes()) {
        return Err(bad().into());
    }
    *phase = Phase::TunnelTls;
    let mut stream = Session::open(links, stamp, s, ip, end)?;
    *phase = Phase::Bind;
    let handle = socket2::SockRef::from(&stream.tls.sock.stream);
    if handle.mark()? != 0 || handle.device()?.as_deref() != Some(name.as_bytes()) {
        return Err(bad().into());
    }
    // No user DNS name until Cloudflare sees two distinct senders. The
    // comparison is in memory only, once for each NEW tunnel connection.
    // If the client routes this resolver directly, fail safely.
    *phase = Phase::TunnelProof;
    let server = witness(&mut stream.tls, end)?;
    *phase = Phase::DirectTls;
    let mut check = Session::open(links, stamp, cfg.socket()?, ip, end)?;
    *phase = Phase::DirectProof;
    let peer = witness(&mut check.tls, end)?;
    *phase = Phase::Compare;
    distinct(server, peer)?;
    *phase = Phase::Link;
    tun_ready(device)?;
    Ok(stream)
}
type Cached = (Ticket, Box<Session>);

// Keep the per-thread fast path until an actual retired connection
// justifies lending its replacement to the next tunnel request.
struct Renewed {
    // Separate direct, automatic-offline and tunnel tickets. The tunnel
    // and direct workers already have independent queues.
    upstreams: [Upstreams<Ticket>; 2],
    ready: std::sync::atomic::AtomicBool,
    idle: Mutex<Vec<(Cached, usize)>>,
}
impl Renewed {
    fn take(&self, path: Ticket) -> Option<(Cached, usize)> {
        // Only a hint. Ownership and all mutations are under the mutex.
        // Missing a concurrent return just keeps the local fast path.
        if !self.ready.load(Ordering::Relaxed) {
            return None;
        }
        let mut idle = self.idle.lock().unwrap();
        if idle.last().is_some_and(|((key, _), _)| *key != path) {
            idle.clear();
        }
        let saved = idle.pop();
        self.ready.store(!idle.is_empty(), Ordering::Relaxed);
        saved
    }
    fn put(&self, saved: Cached, next: usize) {
        let mut idle = self.idle.lock().unwrap();
        if idle.last().is_some_and(|((key, _), _)| *key != saved.0) {
            idle.clear();
        }
        idle.push((saved, next));
        self.ready.store(true, Ordering::Relaxed);
    }
}
struct Worker {
    config: Settings,
    links: Arc<Links>,
    shared: Arc<Renewed>,
    open: Option<Cached>,
    next: usize,
}
impl Worker {
    // A cached tunnel may already have been closed by the peer. Such a
    // stream says nothing about whether a new connection to that same
    // endpoint will work. Give each endpoint one fresh try, sharing the
    // original deadline (including queue time) and the original ticket.
    fn ask(&mut self, query: &[u8], path: Ticket, end: Instant) -> io::Result<Vec<u8>> {
        let vpn = matches!(path.route, Route::Tunnel(_));
        let mut lend = false;
        if vpn {
            if let Some((saved, next)) = self.shared.take(path) {
                self.open = Some(saved);
                self.next = next;
                lend = true;
            }
        }
        let slot = usize::from(matches!(path.route, Route::Offline));
        let health = &self.shared.upstreams[slot];
        let cached = self.open.as_ref().is_some_and(|(old, _)| *old == path);
        if cached && self.next >= 2 {
            // Validate before touching this generation's priority data.
            path.check(&self.links)?;
        }
        let reuse = cached && health.may_reuse(path, self.next, Instant::now());
        if !reuse {
            self.open = None;
            lend = false;
        }
        let mut order = [0; SERVERS.len()];
        let mut defer = None;
        let mut faults = [(Phase::Queue, io::ErrorKind::TimedOut); 1 + SERVERS.len()];
        let mut count = 0;
        let limit = SERVERS.len() + usize::from(reuse);
        for (i, fault) in faults[..limit].iter_mut().enumerate() {
            count = i + 1;
            if remaining(end).is_err() {
                if i != 0 {
                    fault.0 = Phase::Deadline;
                }
                break;
            }
            let began = Instant::now();
            if i == usize::from(reuse) {
                path.check(&self.links)?;
                order = self.shared.upstreams[slot].order(path, began, defer);
            }
            if !(reuse && i == 0) {
                self.next = order[i - usize::from(reuse)];
            }
            let until = upstream::until(began, end, LEG, limit - i);
            let mut phase = Phase::Link;
            match self.attempt(query, path, until, &mut phase) {
                Ok(answer) => {
                    // Reused ordinary streams can also prove a recovery
                    // while another worker still holds a filtered stream.
                    self.shared.upstreams[slot].observe(path, self.next, began, true);
                    if lend {
                        if let Some(saved) = self.open.take() {
                            self.shared.put(saved, self.next);
                        }
                    }
                    return Ok(answer);
                }
                Err(ExchangeError::InvalidPacket) => {
                    // The untrusted stream is dropped by attempt(). Do not
                    // lend it, retry the question or penalize other names.
                    *fault = (phase, io::ErrorKind::InvalidData);
                    break;
                }
                Err(ExchangeError::Transport(e)) => {
                    *fault = phase.fault(&e, until);
                    // A silent or invalid cached exchange is not evidence
                    // of an idle close. Keep its replacement private.
                    if vpn && phase == Phase::Reuse {
                        lend = retired(*fault);
                    }
                    if phase == Phase::Link {
                        break;
                    }
                }
            }
            // An idle close is not an outage. Also never punish an
            // upstream for a local bind failure or a changing route.
            if !retired(*fault) && !matches!(phase, Phase::Bind | Phase::Compare) {
                self.shared.upstreams[slot].observe(path, self.next, began, false);
                if reuse && i == 0 {
                    defer = Some(self.next);
                }
            }
        }
        if vpn {
            report_failure(&faults[..count]);
        }
        Err(bad())
    }
    fn attempt(
        &mut self,
        query: &[u8],
        path: Ticket,
        until: Instant,
        phase: &mut Phase,
    ) -> Result<Vec<u8>, ExchangeError> {
        path.check(&self.links)?;
        let ip = SERVERS[self.next];
        let saved = self.open.take().filter(|(old, _)| *old == path);
        let cached = saved.is_some();
        *phase = Phase::Bind;
        let mut session = match saved {
            Some((_, s)) => s,
            None => Box::new(match path.route {
                Route::Tunnel(i) => {
                    tunnel(&self.config, &self.links, path.stamp, i, ip, until, phase)?
                }
                Route::Offline | Route::Direct => {
                    let socket = self.config.socket()?;
                    *phase = Phase::DirectTls;
                    Session::open(&self.links, path.stamp, socket, ip, until)?
                }
            }),
        };
        *phase = Phase::Link;
        path.check(&self.links)?;
        *phase = if cached { Phase::Reuse } else { Phase::Answer };
        let body = exchange(&mut session.tls, query, until)?;
        *phase = Phase::Link;
        path.check(&self.links)?;
        self.open = Some((path, session));
        Ok(body)
    }
}

enum Destination {
    Udp(Arc<UdpSocket>, SocketAddr, usize),
    Tcp(mpsc::SyncSender<Vec<u8>>),
}
impl Destination {
    fn respond(self, q: &[u8], mut answer: Vec<u8>) {
        match self {
            Self::Udp(socket, addr, limit) => {
                if answer.len() > limit {
                    answer = reply(q, 0, true)
                }
                let _ = socket.send_to(&answer, addr);
            }
            Self::Tcp(sender) => {
                let _ = sender.try_send(answer);
            }
        }
    }
}
struct Work {
    q: Vec<u8>,
    back: Destination,
    path: Ticket,
    end: Instant,
}
impl Work {
    fn fail(self) {
        self.back.respond(&self.q, reply(&self.q, 2, false))
    }
}
fn pool(
    cfg: Settings,
    links: &Arc<Links>,
    name: &str,
    count: usize,
) -> io::Result<mpsc::SyncSender<Work>> {
    let (tx, rx) = mpsc::sync_channel::<Work>(SLOTS);
    let incoming = Arc::new(Mutex::new(rx));
    let shared = Arc::new(Renewed {
        upstreams: [Upstreams::new(), Upstreams::new()],
        ready: std::sync::atomic::AtomicBool::new(false),
        idle: Mutex::new(Vec::with_capacity(count)),
    });
    for _ in 0..count {
        let q = incoming.clone();
        let mut worker = Worker {
            shared: Arc::clone(&shared),
            config: cfg.clone(),
            links: Arc::clone(links),
            open: None,
            next: 0,
        };
        thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || loop {
                let Ok(work) = q.lock().unwrap().recv() else {
                    return;
                };
                let body = worker
                    .ask(&work.q, work.path, work.end)
                    .unwrap_or_else(|_| reply(&work.q, 2, false));
                work.back.respond(&work.q, body);
            })?;
    }
    Ok(tx)
}
// An upstream timeout must not occupy every TCP handler. An admission
// holds one slot only while the client is waiting on this specific leg.
// It also releases on a deadline, disconnect or failed frame write.
const TCP_PER_PATH: usize = 4;
use std::sync::atomic::{AtomicUsize, Ordering};
struct Admission<'a>(&'a AtomicUsize);
impl<'a> Admission<'a> {
    fn reserve(count: &'a AtomicUsize) -> Option<Self> {
        // At most eight front-end threads can enter here. On rejection
        // dropping the temporary slot immediately restores the counter.
        let prior = count.fetch_add(1, Ordering::Relaxed);
        let slot = Self(count);
        (prior < TCP_PER_PATH).then_some(slot)
    }
}
impl Drop for Admission<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
struct Dispatch {
    links: Arc<Links>,
    waiting_direct: AtomicUsize,
    waiting_vpn: AtomicUsize,
    names: Arc<Names>,
    direct: mpsc::SyncSender<Work>,
    vpn: mpsc::SyncSender<Work>,
}
impl Dispatch {
    fn submit(
        &self,
        q: Vec<u8>,
        mut back: Destination,
        explicit: bool,
        end: Instant,
    ) -> Option<Admission<'_>> {
        let Some((cap, name)) = question(&q) else {
            back.respond(&q, reply(&q, 5, false));
            return None;
        };
        if let Destination::Udp(_, _, limit) = &mut back {
            *limit = cap
        }
        let Ok(path) = Ticket::choose(&self.links, !explicit && self.names.direct(&name), explicit)
        else {
            back.respond(&q, reply(&q, 2, false));
            return None;
        };
        let (queue, waiting) = if matches!(path.route, Route::Tunnel(_)) {
            (&self.vpn, &self.waiting_vpn)
        } else {
            (&self.direct, &self.waiting_direct)
        };
        let admission = if matches!(back, Destination::Tcp(_)) {
            let Some(slot) = Admission::reserve(waiting) else {
                back.respond(&q, reply(&q, 2, false));
                return None;
            };
            Some(slot)
        } else {
            None
        };
        if let Err(mpsc::TrySendError::Full(work) | mpsc::TrySendError::Disconnected(work)) =
            queue.try_send(Work { q, back, path, end })
        {
            work.fail();
            return None;
        }
        admission
    }
    fn stream(&self, stream: TcpStream, explicit: bool, end: Instant) -> io::Result<()> {
        remaining(end)?;
        let mut timed = Timed {
            stream,
            deadline: end,
        };
        for _ in 0..8 {
            let q = receive(&mut timed, MAX).map_err(ExchangeError::into_io)?;
            let (send, recv) = mpsc::sync_channel(1);
            let admission = self.submit(q, Destination::Tcp(send), explicit, end);
            let answer = recv.recv_timeout(remaining(end)?).map_err(|_| bad())?;
            client_reply(&mut timed, &answer)?;
            if admission.is_none() {
                break;
            }
        }
        Ok(())
    }
    fn udp(&self, s: Arc<UdpSocket>, explicit: bool) -> io::Result<()> {
        let mut buf = [0u8; MAX + 1];
        loop {
            let (n, peer) = s.recv_from(&mut buf)?;
            if !(12..=MAX).contains(&n) || !peer.ip().is_loopback() {
                continue;
            }
            let _ = self.submit(
                buf[..n].to_vec(),
                Destination::Udp(s.clone(), peer, 512),
                explicit,
                Instant::now() + TTL,
            );
        }
    }
}

pub(super) fn serve(cfg: Settings, names: Arc<Names>) -> io::Result<()> {
    CONTROL
        .set(Socket::new(Domain::IPV4, Type::DGRAM, None)?)
        .map_err(|_| bad())?;
    let links = Links::listen(&cfg.iface)?;
    let addrs = [
        SocketAddr::from((STUB, 53)),
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 58), 535)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 535)),
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 59), 536)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 536)),
    ];
    let sockets = addrs
        .into_iter()
        .map(|addr| {
            Ok((
                TcpListener::bind(addr)?,
                Arc::new(UdpSocket::bind(addr)?),
                addr.port() != 536,
            ))
        })
        .collect::<io::Result<Vec<_>>>()?;
    let dispatch = Arc::new(Dispatch {
        waiting_direct: AtomicUsize::new(0),
        waiting_vpn: AtomicUsize::new(0),
        names,
        direct: pool(cfg.clone(), &links, "dns-direct", 4)?,
        vpn: pool(cfg, &links, "dns-happ", 4)?,
        links,
    });
    // TCP sessions have their own bounded, sleeping front end. A slow
    // persistent client cannot exhaust either encrypted UDP path.
    let (tx, rx) = mpsc::sync_channel(16);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..(2 * TCP_PER_PATH) {
        let d = dispatch.clone();
        let rx = rx.clone();
        thread::Builder::new()
            .name("dns-client".into())
            .spawn(move || loop {
                let Ok((s, explicit, end)) = rx.lock().unwrap().recv() else {
                    return;
                };
                let _ = d.stream(s, explicit, end);
            })?;
    }
    let mut sockets = sockets.into_iter().peekable();
    while let Some((tcp, udp, explicit)) = sockets.next() {
        let sender = tx.clone();
        thread::Builder::new()
            .name("dns-accept".into())
            .spawn(move || {
                for c in tcp.incoming() {
                    match c {
                        Ok(s) if s.peer_addr().is_ok_and(|a| a.ip().is_loopback()) => {
                            let _ = sender.try_send((s, explicit, Instant::now() + TTL));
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
        if sockets.peek().is_none() {
            return dispatch.udp(udp, explicit);
        }
        let d = dispatch.clone();
        thread::Builder::new()
            .name("dns-recv".into())
            .spawn(move || {
                if d.udp(udp, explicit).is_err() {
                    std::process::exit(1)
                }
            })?;
    }
    Err(bad())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_retired_cached_stream_prefers_the_last_working_endpoint() {
        use io::ErrorKind::*;
        for kind in [
            UnexpectedEof,
            BrokenPipe,
            ConnectionReset,
            ConnectionAborted,
            NotConnected,
        ] {
            assert!(retired((Phase::Reuse, kind)));
            assert!(!retired((Phase::Answer, kind)));
            assert!(!retired((Phase::TunnelTls, kind)));
        }
        for kind in [WouldBlock, TimedOut, InvalidData, ConnectionRefused] {
            assert!(!retired((Phase::Reuse, kind)));
        }
    }
    #[test]
    fn timeouts_are_reported_without_error_text() {
        let now = Instant::now();
        let hidden = io::Error::new(io::ErrorKind::WouldBlock, "sensitive message");
        let fault = Phase::TunnelTls.fault(&hidden, now + LEG);
        assert_eq!(fault, (Phase::TunnelTls, io::ErrorKind::TimedOut));
        assert_eq!(format!("{fault:?}"), "(TunnelTls, TimedOut)");
        for phase in [Phase::TunnelProof, Phase::DirectProof] {
            assert_eq!(phase.fault(&bad(), now).1, io::ErrorKind::TimedOut);
            assert_eq!(phase.fault(&bad(), now + LEG).1, io::ErrorKind::InvalidData);
        }
        assert_eq!(
            Phase::Compare.fault(&bad(), now).1,
            io::ErrorKind::InvalidData
        );
    }
    #[test]
    fn exact_match_exceptions_and_boundaries() {
        let f = BTreeMap::from([("HAPP_DIRECT_DNS".into(), "full:a.vk.net ru vk.com".into())]);
        let names = Names::read(
            &f,
            "# direct full:a.vk.net\n# direct ru\n# direct vk.com\n# via secure.vk.com\n",
        )
        .unwrap();
        for name in [
            "vk.com",
            "a.b.vk.com",
            "vk.ru",
            "www.vk.ru",
            "a.vk.net",
            "example.ru",
        ] {
            assert!(names.direct(name), "{name}")
        }
        for name in [
            "notvk.com",
            "vk.com.test",
            "fake.ru.com",
            "a.vk.net.com",
            "b.a.vk.net",
            "secure.vk.com",
            "example.com",
        ] {
            assert!(!names.direct(name), "{name}")
        }
        assert!(Names::read(&f, "# direct ru\n").is_err())
    }
    #[test]
    fn tcp_admission_returns_capacity_on_every_exit() {
        let n = AtomicUsize::new(0);
        let mut taken: Vec<_> = (0..TCP_PER_PATH)
            .map(|_| Admission::reserve(&n).unwrap())
            .collect();
        assert!(Admission::reserve(&n).is_none());
        taken.pop();
        assert!(Admission::reserve(&n).is_some());
        drop(taken);
        assert_eq!(n.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn failures_are_not_disconnects() {
        assert_eq!(select(true, false, || panic!()).unwrap(), Route::Direct);
        assert_eq!(select(false, true, || panic!()).unwrap(), Route::Direct);
        assert_eq!(select(false, false, || Ok(None)).unwrap(), Route::Offline);
        let dev = Device {
            index: 7,
            name: crate::dns_tunnels::Name::parse("hidden-tun").unwrap(),
            driver: Driver::Tun,
            up: true,
        };
        assert_eq!(
            select(false, false, || Ok(Some(dev))).unwrap(),
            Route::Tunnel(dev)
        );
        assert!(select(false, false, || Err(bad())).is_err());
        assert!(distinct(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST).is_err());
        assert!(distinct(Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)).is_ok());
    }
}
