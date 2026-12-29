//! Link generations for split DNS only. A down/up pair can preserve both
//! ifindex and TCP. A previously observed exit is not proof for a new link.
//! Subscribe before first use. Never log netlink data, addresses or names.
use super::bad;
use crate::{
    dns_tunnels::{self, Device, HAPP as TUN},
    rtnl::{Attrs, Netlink},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{fs::File, io::Read, os::fd::FromRawFd};
use std::{
    io,
    net::Shutdown,
    os::fd::AsRawFd,
    sync::{Arc, Mutex, MutexGuard, Weak},
    thread,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Stamp {
    fixed: bool, // Explicit direct queries do not depend on the VPN.
    generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, PartialOrd, Ord)]
enum Change {
    #[default]
    None,
    Tunnel,
    Both,
}

// RTM_NEWLINK/DELLINK have a 16-byte ifinfomsg, IPv4 address changes
// an 8-byte ifaddrmsg. IFLA_IFNAME and IFA_LABEL both have type 3.
fn device(mut attrs: &[u8]) -> Option<&[u8]> {
    while attrs.len() >= 4 {
        let n = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let kind = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3fff;
        let value = attrs.get(4..n)?;
        if kind == 3 {
            let name = value.strip_suffix(&[0])?;
            return (!name.is_empty() && !name.contains(&0)).then_some(name);
        }
        attrs = attrs.get(((n + 3) & !3)..)?;
    }
    None
}

fn changed_for(mut packet: &[u8], wan: &[u8], active: Option<Device>) -> Change {
    let mut result = Change::None;
    while !packet.is_empty() {
        if packet.len() < 16 {
            return Change::Both;
        }
        let n = u32::from_ne_bytes(packet[..4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes([packet[4], packet[5]]);
        let Some(body) = packet.get(16..n) else {
            return Change::Both;
        };
        let Some(next) = packet.get(((n + 3) & !3)..) else {
            return Change::Both;
        };
        packet = next;
        let attrs = match kind {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => body.get(16..),
            libc::RTM_NEWADDR | libc::RTM_DELADDR => body.get(8..),
            2 | 4 => return Change::Both, // NLMSG_ERROR or NLMSG_OVERRUN
            _ => continue,
        };
        let Some(name) = attrs.and_then(device) else {
            return Change::Both;
        };
        if name == wan {
            // The direct address is also one half of every tunnel witness.
            return Change::Both;
        }
        let is_link = matches!(kind, libc::RTM_NEWLINK | libc::RTM_DELLINK);
        let same = active.is_some_and(|d| {
            d.name.text().as_bytes() == name
                || (is_link && d.index == u32::from_ne_bytes(body[4..8].try_into().unwrap()))
        });
        // RTM_NEWLINK often precedes the root owner's network transaction.
        // Revoke the offline ticket immediately, before the next DNS question.
        let tunnel = is_link
            && (matches!(u16::from_ne_bytes([body[2], body[3]]), 65534 | 65535)
                || Attrs::parse(&body[16..])
                    .ok()
                    .and_then(|a| a.get(18))
                    .and_then(|b| Attrs::parse(b).ok())
                    .and_then(|a| a.text(1))
                    .is_some_and(|kind| matches!(kind, "tun" | "amneziawg")));
        if name == TUN.as_bytes() || same || tunnel {
            result = Change::Tunnel;
        }
    }
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Selection {
    Ready(Option<Device>),
    Blocked,
}
impl Selection {
    fn device(self) -> io::Result<Option<Device>> {
        match self {
            Self::Ready(d) => Ok(d),
            Self::Blocked => Err(bad()),
        }
    }
}

// One directory watch tracks atomic replacement of the root-owned file.
// It contains no endpoint, domain, account or process ID.
fn subscribe_registry() -> io::Result<File> {
    // SAFETY: take unique ownership of the new descriptor on success.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let flags = libc::IN_MOVED_TO
        | libc::IN_MOVED_FROM
        | libc::IN_DELETE
        | libc::IN_CLOSE_WRITE
        | libc::IN_ATTRIB
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF;
    // SAFETY: a static C string and a live inotify descriptor.
    if unsafe { libc::inotify_add_watch(fd, c"/run/novpn".as_ptr(), flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn registry_changed(mut events: &File, buf: &mut [u8]) -> io::Result<bool> {
    let mut dirty = false;
    for _ in 0..32 {
        let n = match events.read(buf) {
            Ok(0) => return Err(bad()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(dirty),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let mut tail = &buf[..n];
        while !tail.is_empty() {
            if tail.len() < 16 {
                return Err(bad());
            }
            let flags = u32::from_ne_bytes(tail[4..8].try_into().unwrap());
            let len = u32::from_ne_bytes(tail[12..16].try_into().unwrap()) as usize;
            if flags & (libc::IN_IGNORED | libc::IN_MOVE_SELF | libc::IN_DELETE_SELF) != 0 {
                return Err(bad());
            }
            let name = tail.get(16..16 + len).ok_or_else(bad)?;
            if flags & libc::IN_Q_OVERFLOW != 0
                || name.split(|b| *b == 0).next() == Some(b"dns-tunnels")
            {
                dirty = true
            }
            tail = &tail[16 + len..];
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

#[derive(Default)]
struct State {
    cached: Option<Selection>,
    buffer: Vec<u8>,
    direct: u64,
    split: u64,
    sessions: Vec<(Stamp, Weak<Socket>)>,
}
impl State {
    fn stamp(&self, fixed: bool) -> Stamp {
        Stamp {
            fixed,
            generation: if fixed { self.direct } else { self.split },
        }
    }
    fn invalidate(&mut self, change: Change) {
        if change == Change::None {
            return;
        }
        self.cached = None;
        self.split = self.split.wrapping_add(1);
        if change == Change::Both {
            self.direct = self.direct.wrapping_add(1);
        }
        // Wake blocked TLS reads, including the two exit checks. Never
        // close a raw fd by number: the worker may already have reused it.
        self.sessions.retain(|(stamp, handle)| {
            if stamp.fixed && change == Change::Tunnel {
                return handle.strong_count() > 0;
            }
            if let Some(socket) = handle.upgrade() {
                let _ = socket.shutdown(Shutdown::Both);
            }
            false
        });
    }
    fn validate(&self, stamp: Stamp) -> io::Result<()> {
        if self.stamp(stamp.fixed) == stamp {
            Ok(())
        } else {
            Err(bad())
        }
    }
}

pub(super) struct Links {
    events: Socket,
    registry: File,
    wan: String,
    state: Mutex<State>,
}
impl Links {
    pub(super) fn listen(wan: &str) -> io::Result<Arc<Self>> {
        let events = Socket::new(
            Domain::from(libc::AF_NETLINK),
            Type::RAW,
            Some(Protocol::from(libc::NETLINK_ROUTE)),
        )?;
        // SAFETY: zero is a valid sockaddr_nl (including its padding).
        // Let the kernel allocate a unique port. No traffic subscriptions.
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as _;
        addr.nl_groups = (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR) as u32;
        // SAFETY: address type, family and length match the live socket.
        if unsafe {
            libc::bind(
                events.as_raw_fd(),
                (&raw const addr).cast(),
                size_of_val(&addr) as _,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let links = Arc::new(Self {
            events,
            registry: subscribe_registry()?,
            wan: wan.to_owned(),
            state: Mutex::new(State {
                buffer: vec![0u8; 32768],
                ..State::default()
            }),
        });
        let watcher = Arc::clone(&links);
        thread::Builder::new()
            .name("dns-link".into())
            .spawn(move || {
                // Never keep serving with an unobservable link. The existing
                // service supervisor restarts a failed process with fresh sockets.
                if watcher.wait().is_err() {
                    std::process::exit(1);
                }
            })?;
        Ok(links)
    }

    fn wait(&self) -> io::Result<()> {
        let mut fds = [self.events.as_raw_fd(), self.registry.as_raw_fd()].map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
        loop {
            // SAFETY: a live pair of pollfds, no periodic wakeups.
            if unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, -1) } < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if fds
                .iter()
                .any(|fd| fd.revents & (libc::POLLHUP | libc::POLLNVAL) != 0)
            {
                return Err(bad());
            }
            match self.current() {
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e),
            }
        }
    }

    // Drain queued messages synchronously too. A new request must not race
    // ahead of the sleeping watcher, even if the kernel reused an index.
    fn current(&self) -> io::Result<MutexGuard<'_, State>> {
        let mut state = self.state.lock().map_err(|_| bad())?;
        let mut change = match registry_changed(&self.registry, &mut state.buffer) {
            Ok(true) => Change::Tunnel,
            Ok(false) => Change::None,
            Err(e) => {
                state.invalidate(Change::Tunnel);
                return Err(e);
            }
        };
        let active = state.cached.and_then(|s| s.device().ok().flatten());
        for _ in 0..64 {
            // SAFETY: recvfrom writes at most the buffer size. Only a
            // complete, authenticated kernel datagram is inspected below.
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut len = size_of_val(&addr) as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    self.events.as_raw_fd(),
                    state.buffer.as_mut_ptr().cast(),
                    state.buffer.len(),
                    libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                    (&raw mut addr).cast(),
                    &mut len,
                )
            };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock {
                    state.invalidate(change);
                    return Ok(state);
                }
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                state.invalidate(Change::Both);
                if e.raw_os_error() == Some(libc::ENOBUFS) {
                    continue;
                }
                return Err(e);
            }
            if len as usize != size_of_val(&addr)
                || addr.nl_family as i32 != libc::AF_NETLINK
                || addr.nl_pid != 0
            {
                continue;
            }
            if n == 0 || n as usize > state.buffer.len() {
                change = Change::Both;
                continue;
            }
            let packet = &state.buffer[..n as usize];
            change = change.max(changed_for(packet, self.wan.as_bytes(), active));
        }
        // Bound time under the lock during event storms. No stale tickets
        // while a backlog remains. The watcher will drain the next batch.
        state.invalidate(Change::Both);
        Err(io::ErrorKind::WouldBlock.into())
    }

    pub(super) fn stamp(&self, fixed: bool) -> io::Result<Stamp> {
        Ok(self.current()?.stamp(fixed))
    }
    pub(super) fn selected(&self, stamp: Stamp) -> io::Result<Option<Device>> {
        {
            let state = self.current()?;
            state.validate(stamp)?;
            if let Some(selected) = state.cached {
                return selected.device();
            }
        }
        // Never hold the session lock across enumeration. New events
        // invalidate the stamp and discard a racing discovery result.
        let live = dns_tunnels::snapshot(&mut Netlink::open()?)?;
        let selection =
            match dns_tunnels::load().and_then(|records| dns_tunnels::choose(&live, &records)) {
                Ok(tunnel) => Selection::Ready(tunnel),
                Err(_) => Selection::Blocked,
            };
        let mut state = self.current()?;
        state.validate(stamp)?;
        state.cached = Some(selection);
        selection.device()
    }

    pub(super) fn check(&self, stamp: Stamp) -> io::Result<()> {
        self.current()?.validate(stamp)
    }
    pub(super) fn track(&self, stamp: Stamp, socket: &Socket) -> io::Result<Arc<Socket>> {
        let handle = Arc::new(socket.try_clone()?);
        let mut state = self.current()?;
        state.validate(stamp)?;
        // Weak registrations never retain a closed connection. At most
        // one connection per worker plus the temporary direct witnesses.
        state.sessions.retain(|(_, s)| s.strong_count() > 0);
        state.sessions.push((stamp, Arc::downgrade(&handle)));
        Ok(handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn changed(msg: &[u8], wan: &[u8]) -> Change {
        changed_for(msg, wan, None)
    }
    fn message(kind: u16, name: &str) -> Vec<u8> {
        let header = if matches!(kind, libc::RTM_NEWLINK | libc::RTM_DELLINK) {
            16
        } else {
            8
        };
        let mut v = vec![0u8; 16 + header];
        v[4..6].copy_from_slice(&kind.to_ne_bytes());
        // An unrelated attribute uses non-trivial alignment.
        v.extend_from_slice(&5_u16.to_ne_bytes());
        v.extend_from_slice(&7_u16.to_ne_bytes());
        v.extend_from_slice(&[42, 0, 0, 0]);
        v.extend_from_slice(&((5 + name.len()) as u16).to_ne_bytes());
        v.extend_from_slice(&3_u16.to_ne_bytes());
        v.extend_from_slice(name.as_bytes());
        v.push(0);
        v.resize(v.len().next_multiple_of(4), 0);
        let len = v.len() as u32;
        v[..4].copy_from_slice(&len.to_ne_bytes());
        v
    }

    #[test]
    fn watches_just_the_two_interfaces_and_their_addresses() {
        for kind in [
            libc::RTM_NEWLINK,
            libc::RTM_DELLINK,
            libc::RTM_NEWADDR,
            libc::RTM_DELADDR,
        ] {
            let mut messages = message(kind, "happ-xray-other");
            assert_eq!(changed(&messages, b"enp3s0"), Change::None);
            messages.extend(message(kind, TUN));
            assert_eq!(changed(&messages, b"enp3s0"), Change::Tunnel);
            messages.extend(message(kind, "enp3s0"));
            assert_eq!(changed(&messages, b"enp3s0"), Change::Both);
        }
    }

    #[test]
    fn overruns_and_bad_frames_retire_both_proofs() {
        let correct = message(libc::RTM_NEWLINK, TUN);
        for n in 1..correct.len() {
            assert_eq!(changed(&correct[..n], b"wan"), Change::Both);
        }
        for kind in [2, 4] {
            assert_eq!(changed(&message(kind, "other"), b"wan"), Change::Both);
        }
        for n in [0_u16, 1, 3, 4, 0xffff] {
            let mut bad_frame = correct.clone();
            bad_frame[32..34].copy_from_slice(&n.to_ne_bytes());
            assert_eq!(changed(&bad_frame, b"wan"), Change::Both);
        }
        let mut bad_size = correct;
        bad_size[..4].copy_from_slice(&0_u32.to_ne_bytes());
        assert_eq!(changed(&bad_size, b"wan"), Change::Both);
    }

    #[test]
    fn down_up_invalidates_online_and_offline_without_touching_fixed_direct() {
        let mut s = State::default();
        let direct = s.stamp(true);
        let tunnel = s.stamp(false);
        s.invalidate(Change::Tunnel);
        let offline = s.stamp(false);
        s.invalidate(Change::Tunnel);
        assert!(s.validate(tunnel).is_err());
        assert!(s.validate(offline).is_err());
        assert!(s.validate(direct).is_ok());
        let next = s.stamp(false);
        s.invalidate(Change::Both);
        assert!(s.validate(direct).is_err());
        assert!(s.validate(next).is_err());
    }
}
