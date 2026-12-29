//! Synchronous unicast NETLINK_ROUTE. An interrupted or truncated dump must
//! never be interpreted as a missing route or as an empty policy table.
use crate::invalid;
use std::{
    ffi::c_int,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

pub const V4: u8 = 2;
pub const V6: u8 = 10;
const AF_NETLINK: u16 = 16;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const DUMP: u16 = 0x300;
const DUMP_INTR: u16 = 16;
pub const CREATE: u16 = 0x400;
pub const REPLACE: u16 = 0x100;
pub const EXCL: u16 = 0x200;
#[repr(C)]
#[derive(Default)]
struct Address {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}
#[repr(C)]
struct Timeout {
    seconds: i64,
    micros: i64,
}
unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn sendto(
        fd: c_int,
        buf: *const u8,
        len: usize,
        flags: c_int,
        to: *const Address,
        alen: u32,
    ) -> isize;
    fn recvfrom(
        fd: c_int,
        buf: *mut u8,
        len: usize,
        flags: c_int,
        from: *mut Address,
        alen: *mut u32,
    ) -> isize;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, value: *const Timeout, len: u32) -> c_int;
}
pub fn bind_tunnel(fd: c_int, dev: &str) -> io::Result<()> {
    if !crate::assignments::iface(dev) {
        return Err(invalid());
    }
    let name = std::ffi::CString::new(dev).map_err(|_| invalid())?;
    // SAFETY: Linux setsockopt takes const void*. Option 25 consumes
    // exactly the supplied NUL-terminated IFNAMSIZ-limited interface.
    if unsafe { setsockopt(fd, 1, 25, name.as_ptr().cast(), (dev.len() + 1) as u32) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
/// Bind the socket before opening a DNS connection. A connect followed by
/// SO_BINDTODEVICE would already have sent the SYN via the default route.
pub fn dns_stream(
    dev: &str,
    server: Ipv4Addr,
    timeout: std::time::Duration,
) -> io::Result<std::net::TcpStream> {
    #[repr(C)]
    struct Endpoint {
        family: u16,
        port: u16,
        address: [u8; 4],
        pad: [u8; 8],
    }
    unsafe extern "C" {
        fn connect(fd: c_int, peer: *const Endpoint, size: u32) -> c_int;
    }
    // SAFETY: Linux AF_INET, SOCK_STREAM | SOCK_CLOEXEC. No borrowed pointers.
    let raw = unsafe { socket(2, 1 | 0o2000000, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a new stream descriptor returned by socket(), owned once.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(raw) };
    bind_tunnel(raw, dev)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let peer = Endpoint {
        family: 2,
        port: 53u16.to_be(),
        address: server.octets(),
        pad: [0; 8],
    };
    // SAFETY: Linux sockaddr_in, family in host order, port/IP network order.
    if unsafe { connect(raw, &peer, std::mem::size_of::<Endpoint>() as u32) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stream)
}
fn align(n: usize) -> usize {
    (n + 3) & !3
}
fn word(data: &[u8]) -> u16 {
    u16::from_ne_bytes(data[..2].try_into().unwrap())
}
fn dword(data: &[u8]) -> u32 {
    u32::from_ne_bytes(data[..4].try_into().unwrap())
}

pub struct Attrs<'a>(Vec<(u16, &'a [u8])>);
impl<'a> Attrs<'a> {
    pub fn parse(mut data: &'a [u8]) -> io::Result<Self> {
        let mut attrs = Vec::new();
        while !data.is_empty() {
            if data.len() < 4 {
                return Err(invalid());
            }
            let len = word(data) as usize;
            if len < 4 || len > data.len() {
                return Err(invalid());
            }
            attrs.push((word(&data[2..]) & 0x3fff, &data[4..len]));
            data = &data[align(len).min(data.len())..];
        }
        Ok(Self(attrs))
    }
    pub fn only(&self, keys: &[u16]) -> bool {
        self.0.iter().all(|(k, _)| keys.contains(k))
    }
    pub fn get(&self, kind: u16) -> Option<&'a [u8]> {
        self.0.iter().find(|(k, _)| *k == kind).map(|p| p.1)
    }
    pub fn n(&self, kind: u16) -> Option<u32> {
        self.get(kind).filter(|v| v.len() == 4).map(dword)
    }
    pub fn text(&self, kind: u16) -> Option<&'a str> {
        std::str::from_utf8(self.get(kind)?.strip_suffix(&[0])?).ok()
    }
    pub fn addr(&self, kind: u16, af: u8) -> Option<IpAddr> {
        let bytes = self.get(kind)?;
        match af {
            V4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
            V6 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
            _ => None,
        }
    }
}

pub struct Message(pub Vec<u8>);
impl Message {
    pub fn new(family: u8) -> Self {
        let mut data = vec![0; 12];
        data[0] = family;
        Self(data)
    }
    pub fn put(&mut self, kind: u16, bytes: &[u8]) {
        let len = bytes.len() + 4;
        self.0.extend_from_slice(&(len as u16).to_ne_bytes());
        self.0.extend_from_slice(&kind.to_ne_bytes());
        self.0.extend_from_slice(bytes);
        self.0.resize(align(self.0.len()), 0);
    }
    pub fn number(&mut self, kind: u16, value: u32) {
        self.put(kind, &value.to_ne_bytes())
    }
    pub fn addr(&mut self, kind: u16, address: IpAddr) {
        match address {
            IpAddr::V4(a) => self.put(kind, &a.octets()),
            IpAddr::V6(a) => self.put(kind, &a.octets()),
        }
    }
}
pub struct Netlink {
    fd: OwnedFd,
    seq: u32,
    scratch: Vec<u8>,
}
impl Netlink {
    pub fn open() -> io::Result<Self> {
        // SAFETY: Linux SOCK_RAW | SOCK_CLOEXEC. No subscriptions. The first
        // send binds a private unicast port. All calls run on a single thread.
        let fd = unsafe { socket(AF_NETLINK.into(), 3 | 0x80000, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let timeout = Timeout {
            seconds: 3,
            micros: 0,
        };
        // SAFETY: SO_RCVTIMEO and struct timeval for supported 64-bit Linux ABIs.
        if unsafe { setsockopt(fd.as_raw_fd(), 1, 20, &timeout, size_of::<Timeout>() as u32) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            seq: 0,
            scratch: vec![0; 131072],
        })
    }
    pub fn dump(
        &mut self,
        kind: u16,
        af: u8,
        mut read: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut message = Message::new(af);
        if kind == 18 {
            message.0.resize(16, 0)
        }
        // Always consume NLMSG_DONE. A semantic error (for example a
        // foreign route) must not leave the next rollback reading stale data.
        let mut result = Ok(());
        self.request(kind, DUMP, message, |op, data| {
            if result.is_ok() {
                result = if op != kind - 2 {
                    Err(invalid())
                } else {
                    read(data)
                };
            }
            Ok(())
        })?;
        result
    }
    /// Match ip route get ... mark ... oif ..., without sending any traffic.
    pub fn egress(&mut self, address: Ipv4Addr, mark: u32) -> io::Result<u32> {
        let mut m = Message::new(V4);
        m.0[1] = 32;
        m.addr(1, address.into());
        m.number(16, mark);
        let mut interface = None;
        self.request(26, ACK, m, |op, data| {
            if op != 24 || data.len() < 12 || data[0] != V4 || data[7] != 1 {
                return Err(invalid());
            }
            interface = Attrs::parse(&data[12..])?.n(4);
            Ok(())
        })?;
        interface.ok_or_else(invalid)
    }
    pub fn direct(&mut self, address: Ipv4Addr, mark: u32, index: u32) -> io::Result<bool> {
        let mut m = Message::new(V4);
        m.0[1] = 32;
        m.addr(1, address.into());
        m.number(4, index);
        m.number(16, mark);
        let mut ok = false;
        self.request(26, ACK, m, |op, data| {
            if op != 24 || data.len() < 12 || data[0] != V4 {
                return Err(invalid());
            }
            ok = data[7] == 1 && Attrs::parse(&data[12..])?.n(4) == Some(index);
            Ok(())
        })?;
        Ok(ok)
    }
    pub fn change(&mut self, kind: u16, flags: u16, msg: Message) -> io::Result<()> {
        self.request(kind, flags | ACK, msg, |_, _| Err(invalid()))
    }
    fn request(
        &mut self,
        kind: u16,
        flags: u16,
        msg: Message,
        mut read: impl FnMut(u16, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.seq = self.seq.wrapping_add(1);
        let mut bytes = Vec::with_capacity(msg.0.len() + 16);
        bytes.extend_from_slice(&((16 + msg.0.len()) as u32).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&(flags | REQUEST).to_ne_bytes());
        bytes.extend_from_slice(&self.seq.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend(msg.0);
        let kernel = Address {
            family: AF_NETLINK,
            ..Address::default()
        };
        let fd = self.fd.as_raw_fd();
        // SAFETY: all pointers valid for the provided lengths, kernel peer only.
        let sent = unsafe {
            sendto(
                fd,
                bytes.as_ptr(),
                bytes.len(),
                0,
                &kernel,
                size_of::<Address>() as u32,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        if sent as usize != bytes.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        loop {
            let mut addr = Address::default();
            let mut len = size_of::<Address>() as u32;
            // SAFETY: full length of initialized storage. MSG_TRUNC lets us
            // reject an oversized datagram instead of accepting a partial dump.
            let got = unsafe {
                recvfrom(
                    fd,
                    self.scratch.as_mut_ptr(),
                    self.scratch.len(),
                    0x20,
                    &mut addr,
                    &mut len,
                )
            };
            if got < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if got == 0
                || got as usize > self.scratch.len()
                || len != size_of::<Address>() as u32
                || addr.family != AF_NETLINK
                || addr.pid != 0
                || addr.groups != 0
            {
                return Err(invalid());
            }
            let mut buf = &self.scratch[..got as usize];
            while !buf.is_empty() {
                if buf.len() < 16 {
                    return Err(invalid());
                }
                let n = dword(buf) as usize;
                let op = word(&buf[4..]);
                if n < 16 || n > buf.len() || dword(&buf[8..]) != self.seq {
                    return Err(invalid());
                }
                if word(&buf[6..]) & DUMP_INTR != 0 {
                    return Err(io::Error::other("Netlink dump interrupted"));
                }
                let data = &buf[16..n];
                match op {
                    2 | 3 => {
                        if data.len() < 4 {
                            return Err(invalid());
                        }
                        let code = dword(data) as i32;
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(code.saturating_neg()));
                        }
                        if (op == 2) != (flags & ACK != 0) {
                            return Err(invalid());
                        }
                        return Ok(());
                    }
                    1 => (),
                    4 => return Err(io::Error::other("Netlink overrun")),
                    _ => read(op, data)?,
                }
                buf = &buf[align(n).min(buf.len())..];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attributes() {
        for value in [
            &[2, 0, 9, 0][..],
            &[7, 0, 1, 0, 1, 2],
            &[3, 0],
            &[0, 0, 0, 0],
        ] {
            assert!(Attrs::parse(value).is_err())
        }
        let mut m = Message::new(V6);
        m.number(6, 1234);
        m.put(21, &[242]);
        m.addr(1, "2001:db8::1".parse().unwrap());
        let a = Attrs::parse(&m.0[12..]).unwrap();
        assert_eq!(a.n(6), Some(1234));
        assert_eq!(a.addr(1, V6).unwrap().to_string(), "2001:db8::1");
        assert!(a.only(&[6, 1, 21]) && !a.only(&[1, 6]));
    }
}
