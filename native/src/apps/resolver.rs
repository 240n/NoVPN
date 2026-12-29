//! The supervisor owns nft and the privileged listen addresses. It never
//! parses wire data. Its child drops uid, gid and supplementary groups before
//! exec, and may only request a bounded, typed public IPv4 mapping. DNS
//! upstream sockets are bound to the tunnel before sending any bytes.
use super::dataplane;
use crate::{invalid, nft::Client, read, support};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{
            net::{UnixDatagram, UnixStream},
            process::CommandExt,
        },
    },
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
#[path = "../../split/src/wire.rs"]
mod wire;

const SERVICE: u32 = 65534;
const TIMEOUT: Duration = Duration::from_millis(850);
const MAX: usize = 2046;

pub(super) fn address(i: usize) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 96, 0)) + 1 + i as u32)
}
fn journal(uid: u32) -> String {
    format!("/run/novpn/aliases-{uid}")
}
pub(super) fn lock_aliases(uid: u32) -> io::Result<fs::File> {
    support::lock(&format!("/run/novpn/aliases-{uid}.lock"), true)
}
pub(super) fn history(uid: u32) -> io::Result<Vec<Ipv4Addr>> {
    let raw = match fs::read_to_string(journal(uid)) {
        Ok(value) => value,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e),
    };
    if raw.len() > 16 * MAX {
        return Err(invalid());
    }
    let list = raw
        .lines()
        .map(|line| {
            line.parse()
                .ok()
                .filter(|v| wire::public(*v))
                .ok_or_else(invalid)
        })
        .collect::<io::Result<Vec<Ipv4Addr>>>()?;
    if list.len() > MAX {
        return Err(invalid());
    }
    Ok(list)
}
pub(super) fn restore(uid: u32, rows: &[Ipv4Addr]) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let pairs = rows
        .iter()
        .enumerate()
        .map(|(i, ip)| format!("{} : {ip}", address(i)))
        .collect::<Vec<_>>()
        .join(", ");
    format!("add element inet nv_split_{uid} aliases {{ {pairs} }}\n")
}
struct Publisher {
    uid: u32,
    net: Client,
    known: BTreeMap<Ipv4Addr, Ipv4Addr>,
    issued: Vec<Ipv4Addr>,
}
impl Publisher {
    fn new(uid: u32) -> io::Result<Self> {
        let issued = history(uid)?;
        let known = issued
            .iter()
            .enumerate()
            .map(|(i, ip)| (*ip, address(i)))
            .collect();
        Ok(Self {
            uid,
            net: Client::default(),
            known,
            issued,
        })
    }
    fn publish(&mut self, ip: Ipv4Addr) -> io::Result<Ipv4Addr> {
        if !wire::public(ip) {
            return Err(invalid());
        }
        if let Some(addr) = self.known.get(&ip) {
            return Ok(*addr);
        }
        if self.issued.len() >= MAX {
            return Err(io::Error::other("Исчерпан диапазон адресов Steam."));
        }
        let _lock = lock_aliases(self.uid)?;
        let addr = address(self.issued.len());
        // Reserve before inserting. Worker restarts cannot retarget an
        // alias cached by Steam. The journal lives only in the root-owned
        // runtime directory. No hostnames, arguments or DNS packets.
        let mut data = self
            .issued
            .iter()
            .map(|v| format!("{v}\n"))
            .collect::<String>();
        data.push_str(&format!("{ip}\n"));
        support::atomic(journal(self.uid), &data, 0o600)?;
        self.issued.push(ip);
        self.net.send(&format!(
            "add element inet nv_split_{} aliases {{ {addr} : {ip} }}\n",
            self.uid
        ))?;
        self.known.insert(ip, addr);
        Ok(addr)
    }
}
pub(super) fn readiness(uid: u32) -> String {
    format!("/run/novpn/split-ready-{uid}.lock")
}
/// Query the kernel-held readiness lock only on demand. A leftover
/// inode after a crash cannot look like a running resolver.
pub(super) fn running(uid: u32) -> io::Result<bool> {
    let file = match fs::File::open(readiness(uid)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    match file.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(fs::TryLockError::WouldBlock) => Ok(true),
        Err(fs::TryLockError::Error(e)) => Err(e),
    }
}
pub(super) fn run(uid: u32) -> io::Result<()> {
    let vpn = read(dataplane::file(uid))?;
    let bind = (dataplane::dns(uid), 53);
    let udp = UdpSocket::bind(bind)?;
    let tcp = TcpListener::bind(bind)?;
    crate::rtnl::bind_tunnel(udp.as_raw_fd(), "lo")?;
    crate::rtnl::bind_tunnel(tcp.as_raw_fd(), "lo")?;
    let (mut channel, worker) = UnixStream::pair()?;
    let mut publisher = Publisher::new(uid)?;
    let mut child = Command::new(crate::CORE)
        .args(["apps", "resolver-child", &vpn])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(udp)))
        .stdout(Stdio::from(OwnedFd::from(tcp)))
        .stderr(Stdio::from(OwnedFd::from(worker)))
        .uid(SERVICE)
        .gid(SERVICE)
        .spawn()?;
    let result = (|| -> io::Result<()> {
        let mut buf = [0u8; 4];
        channel.set_read_timeout(Some(Duration::from_secs(2)))?;
        channel.read_exact(&mut buf)?;
        if buf != *b"DNS1" {
            return Err(invalid());
        }
        channel.set_read_timeout(None)?;
        // Held exclusively after the unprivileged child confirms its
        // tunnel socket. The kernel releases this even after SIGKILL.
        let _ready = support::lock(&readiness(uid), true)?;
        if let Some(path) = std::env::var_os("NOTIFY_SOCKET") {
            let socket = UnixDatagram::unbound()?;
            socket.send_to(b"READY=1", path)?;
        }
        loop {
            channel.read_exact(&mut buf)?;
            let alias = publisher
                .publish(buf.into())
                .unwrap_or(Ipv4Addr::UNSPECIFIED);
            channel.write_all(&alias.octets())?;
        }
    })();
    let _ = child.kill();
    let _ = child.wait();
    result
}
fn query_tcp(vpn: &str, server: Ipv4Addr, q: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = crate::rtnl::dns_stream(vpn, server, TIMEOUT)?;
    let len = (q.len() as u16).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(q)?;
    let mut size = [0; 2];
    stream.read_exact(&mut size)?;
    let n = u16::from_be_bytes(size) as usize;
    if !(12..=16_384).contains(&n) {
        return Err(invalid());
    }
    let mut body = vec![0; n];
    stream.read_exact(&mut body)?;
    Ok(body)
}
fn query_udp(vpn: &str, server: Ipv4Addr, q: &[u8], end: usize) -> io::Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    crate::rtnl::bind_tunnel(sock.as_raw_fd(), vpn)?;
    sock.set_read_timeout(Some(TIMEOUT))?;
    sock.connect((server, 53))?;
    sock.send(q)?;
    let mut buf = [0; 4097];
    let n = sock.recv(&mut buf)?;
    if !wire::matches_query(q, &buf[..n], end) {
        return Err(invalid());
    }
    if buf[2] & 2 != 0 || n > 4096 {
        return query_tcp(vpn, server, q);
    }
    Ok(buf[..n].to_vec())
}
fn upstream(vpn: &str, q: &[u8], end: usize, tcp: bool) -> io::Result<Vec<u8>> {
    for server in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)] {
        let reply = if tcp {
            query_tcp(vpn, server, q)
        } else {
            query_udp(vpn, server, q, end)
        };
        let Ok(buf) = reply else { continue };
        if wire::matches_query(q, &buf, end) && buf[2] & 2 == 0 && buf[3] & 15 != 2 {
            return Ok(buf);
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}
struct Cache {
    control: UnixStream,
    saved: BTreeMap<String, (Ipv4Addr, Instant)>,
}
fn respond(vpn: &str, shared: &Mutex<Cache>, q: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let (name, kind, end) = wire::question(q)?;
    let fail = || wire::answer(q, end, None, true);
    if !wire::content(&name) {
        return Some(upstream(vpn, q, end, tcp).unwrap_or_else(|_| fail()));
    }
    if kind != 1 {
        return Some(wire::answer(q, end, None, false));
    }
    let cached = shared.lock().ok()?.saved.get(&name).copied();
    let mut found = cached.filter(|(_, t)| *t > Instant::now());
    if found.is_none() {
        let real = upstream(vpn, q, end, tcp)
            .ok()
            .and_then(|a| wire::content_address(q, &a));
        let Some((ip, ttl)) = real else {
            return Some(fail());
        };
        let mut cache = shared.lock().ok()?;
        cache.control.write_all(&ip.octets()).ok()?;
        let mut response = [0; 4];
        cache.control.read_exact(&mut response).ok()?;
        let alias = Ipv4Addr::from(response);
        if alias.is_unspecified() {
            return Some(fail());
        }
        let t = Instant::now() + Duration::from_secs(ttl.into());
        if cache.saved.len() >= MAX {
            cache
                .saved
                .retain(|_, (_, expiry)| *expiry > Instant::now())
        }
        if ttl > 0 && cache.saved.len() < MAX {
            cache.saved.insert(name, (alias, t));
        }
        found = Some((alias, t));
    }
    let (alias, t) = found?;
    let mut out = wire::answer(q, end, Some(alias), false);
    let remain = t.saturating_duration_since(Instant::now()).as_secs() as u32;
    out[end + 6..end + 10].copy_from_slice(&remain.to_be_bytes());
    Some(out)
}
/// This loopback stub answers one TCP question per connection. Keep the
/// length, response and FIN together where possible. If the client closes
/// between the reply and a separate FIN, Linux may emit an ownerless ACK
/// outside the per-user DNS zone. The egress guard still rejects it.
fn finish_reply(socket: &std::net::TcpStream, answer: &[u8]) -> io::Result<()> {
    use std::ffi::{c_int, c_void};
    use std::net::Shutdown;
    unsafe extern "C" {
        fn send(fd: c_int, data: *const c_void, len: usize, flags: c_int) -> isize;
    }
    const MSG_MORE: c_int = 0x8000;
    const MSG_NOSIGNAL: c_int = 0x4000;
    let length = u16::try_from(answer.len()).map_err(|_| invalid())?;
    let mut frame = Vec::with_capacity(answer.len() + 2);
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(answer);
    let mut left = frame.as_slice();
    while !left.is_empty() {
        // SAFETY: Linux send() borrows this live descriptor and initialized
        // slice only for the duration of the synchronous call.
        let sent = unsafe {
            send(
                socket.as_raw_fd(),
                left.as_ptr().cast(),
                left.len(),
                MSG_MORE | MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if sent == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        left = &left[sent as usize..];
    }
    socket.shutdown(Shutdown::Write)
}

pub(super) fn child(vpn: &str) -> io::Result<()> {
    if crate::uid() != SERVICE || crate::euid() != SERVICE || !crate::assignments::iface(vpn) {
        return Err(invalid());
    }
    // Duplicate the descriptors provided by our supervisor. No raw fd
    // ownership assumptions and no credentials, address or rules from IPC.
    let udp = UdpSocket::from(io::stdin().as_fd().try_clone_to_owned()?);
    let tcp = TcpListener::from(io::stdout().as_fd().try_clone_to_owned()?);
    let mut control = UnixStream::from(io::stderr().as_fd().try_clone_to_owned()?);
    let _ = fs::metadata("/proc/self")?;
    let check = UdpSocket::bind("0.0.0.0:0")?;
    crate::rtnl::bind_tunnel(check.as_raw_fd(), vpn)?;
    control.set_read_timeout(Some(Duration::from_secs(2)))?;
    control.write_all(b"DNS1")?;
    let shared = Arc::new(Mutex::new(Cache {
        control,
        saved: BTreeMap::new(),
    }));
    let tcp_cache = shared.clone();
    let name = vpn.to_owned();
    std::thread::spawn(move || {
        for conn in tcp.incoming() {
            let Ok(mut s) = conn else { continue };
            if !s.peer_addr().is_ok_and(|p| p.ip().is_loopback()) {
                continue;
            }
            let _ = s.set_read_timeout(Some(TIMEOUT));
            let _ = s.set_write_timeout(Some(TIMEOUT));
            let mut size = [0; 2];
            if s.read_exact(&mut size).is_err() {
                continue;
            }
            let n = u16::from_be_bytes(size) as usize;
            if n > 4096 {
                continue;
            }
            let mut q = [0; 4096];
            if s.read_exact(&mut q[..n]).is_err() {
                continue;
            }
            if let Some(reply) = respond(&name, &tcp_cache, &q[..n], true) {
                let _ = finish_reply(&s, &reply);
            }
        }
    });
    let mut buf = [0; 4096];
    loop {
        let (n, peer) = udp.recv_from(&mut buf)?;
        if !peer.ip().is_loopback() {
            continue;
        }
        if let Some(answer) = respond(vpn, &shared, &buf[..n], false) {
            let _ = udp.send_to(&answer, peer);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp_frame_has_exact_size_and_prompt_eof() {
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for n in [12usize, 512, 4096, 16384] {
            let mut reader = std::net::TcpStream::connect(server.local_addr().unwrap()).unwrap();
            reader.set_read_timeout(Some(TIMEOUT)).unwrap();
            let (writer, _) = server.accept().unwrap();
            let reply = vec![0x5a; n];
            finish_reply(&writer, &reply).unwrap();
            let mut frame = Vec::new();
            reader.read_to_end(&mut frame).unwrap();
            assert_eq!(frame[..2], (n as u16).to_be_bytes());
            assert_eq!(frame[2..], reply);
        }
    }
}
