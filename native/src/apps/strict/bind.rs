//! Reject foreign local endpoints before Linux assigns an address or port.
//! Explicit addresses come only from the verified uplink. The packet hooks
//! remain authoritative for implicit binds, existing fds and route changes.
use super::bind_once;
use crate::{
    apps::{
        asm::*,
        btf::Kernel,
        hooks::{sk, slot, Hooks},
        linux::{self, Hook, Program},
        STRICT,
    },
    invalid,
    rtnl::{Attrs, Netlink, V4, V6},
};
use std::{
    io,
    net::IpAddr,
    os::fd::{AsRawFd, OwnedFd},
    path::PathBuf,
};

const GET_ADDR: u16 = 22;
const MAX_ADDRESSES: u32 = 1023;
const DAD_FAILED: u32 = 0x08;
const TENTATIVE: u32 = 0x40;
const MAPPED: u32 = u32::from_ne_bytes([0, 0, 255, 255]);

// RTM_NEWADDR: the IFA_ADDRESS of a point-to-point link can be its *peer*.
// Use IFA_LOCAL first, even if a different IFA_ADDRESS is also present.
fn address(data: &[u8], index: u32) -> io::Result<Option<[u8; 16]>> {
    let head = data.get(..8).ok_or_else(invalid)?;
    let af = head[0];
    if !matches!(af, V4 | V6) || head[4..] != index.to_ne_bytes() {
        return Ok(None);
    }
    let attrs = Attrs::parse(&data[8..])?;
    let flags = match attrs.get(8) {
        Some(_) => attrs.n(8).ok_or_else(invalid)?,
        None => u32::from(head[2]),
    };
    if flags & (DAD_FAILED | TENTATIVE) != 0 {
        return Ok(None);
    }
    let key = if attrs.get(2).is_some() { 2 } else { 1 };
    let ip = attrs.addr(key, af).ok_or_else(invalid)?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return Ok(None);
    }
    Ok(match ip {
        IpAddr::V4(v) if !v.is_broadcast() => Some(v.to_ipv6_mapped().octets()),
        IpAddr::V6(v) if v.to_ipv4_mapped().is_none() => Some(v.octets()),
        _ => None,
    })
}

fn snapshot(index: u32) -> io::Result<OwnedFd> {
    // NO_PREALLOC and RDONLY_PROG. A failed/interrupted dump never publishes
    // individual entries to readers. Zero is reserved for wildcard binds.
    let map = linux::map("nv_local", 1, 16, 4, MAX_ADDRESSES + 1, 1 | (1 << 7))?;
    if index != 0 {
        if !(2..=i32::MAX as u32).contains(&index) {
            return Err(invalid());
        }
        let value = index.to_ne_bytes();
        let add = |key: &[u8; 16]| {
            linux::update(&map, key, &value).map_err(|error| {
                if error.kind() == io::ErrorKind::ArgumentListTooLong {
                    // BPF_MAP_UPDATE_ELEM reports E2BIG for a full hash map.
                    io::Error::other(format!(
                        "У прямого адаптера больше {MAX_ADDRESSES} адресов. Новые привязки в режиме «Только напрямую» запрещены."
                    ))
                } else {
                    error
                }
            })
        };
        add(&[0; 16])?;
        Netlink::open()?.dump(GET_ADDR, 0, |row| {
            if let Some(key) = address(row, index)? {
                add(&key)?;
            }
            Ok(())
        })?;
    }
    Ok(map)
}

fn publish(outer: &OwnedFd, inner: &OwnedFd) -> io::Result<()> {
    linux::update(outer, &[0; 4], &inner.as_raw_fd().to_ne_bytes())
}

pub(in crate::apps) fn index(device: u32) -> io::Result<OwnedFd> {
    let map = snapshot(device)?;
    let outer = linux::rule_index(&map)?;
    publish(&outer, &map)?;
    Ok(outer)
}

// One immutable address table per network transaction, independent of the
// number of sessions or legacy wrappers. No address dump on a plain login.
#[derive(Default)]
pub(in crate::apps) struct Refresh(Option<OwnedFd>);

impl Refresh {
    pub(in crate::apps) fn replace(&mut self, outer: &OwnedFd, device: u32) -> io::Result<()> {
        let result = (|| {
            let map = match &self.0 {
                Some(map) => map,
                None => self.0.insert(snapshot(device)?),
            };
            publish(outer, map)
        })();
        if result.is_err() {
            // An empty snapshot keeps a running legacy session eligible for
            // recovery on the next network event. If even that allocation
            // fails, remove the slot so the last good addresses cannot leak.
            if snapshot(0)
                .and_then(|empty| publish(outer, &empty))
                .is_err()
            {
                let _ = linux::clear_index(outer);
            }
        }
        result
    }
}

// The old --torrent launcher has no long-lived controller or BPF LSM
// requirement. Keep a slot for its scopes until the matching mark is retired.
pub(crate) const WRAPPER: &str = "novpn_local_";
pub(crate) fn wrapper_path(uid: u32) -> PathBuf {
    PathBuf::from(format!("/sys/fs/bpf/{WRAPPER}{uid}"))
}
pub(crate) fn prepare_wrapper(uid: u32) -> io::Result<()> {
    let path = wrapper_path(uid);
    if path.try_exists()? {
        return Ok(());
    }
    linux::pin(&linux::rule_index(&snapshot(0)?)?, &path)
}
pub(crate) fn retire_wrapper(uid: u32) -> io::Result<()> {
    let path = wrapper_path(uid);
    if let Some(map) = active_wrapper(uid)? {
        linux::clear_index(&map)?;
    }
    crate::support::unlink(path)
}
pub(in crate::apps) fn active_wrapper(uid: u32) -> io::Result<Option<OwnedFd>> {
    let path = wrapper_path(uid);
    if !path.try_exists()? {
        return Ok(None);
    }
    let outer = linux::get(&path)?;
    match linux::lookup::<4>(&outer, &[0; 4]) {
        Ok(_) => Ok(Some(outer)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
pub(super) fn wrapper_index(uid: u32, device: u32) -> io::Result<OwnedFd> {
    let outer = linux::get(&wrapper_path(uid))?;
    Refresh::default().replace(&outer, device)?;
    Ok(outer)
}

// Retain only six offsets/IDs in the socket-activated wrapper worker.
#[derive(Clone, Copy)]
struct Scope {
    ctx: u32,
    cast: u32,
    sockaddr: u32,
    addr: i16,
    len: i16,
    zone: i16,
}

impl Scope {
    fn resolve(btf: &Kernel) -> io::Result<Self> {
        Ok(Self {
            ctx: btf.symbol("bpf_cast_to_kern_ctx")?,
            cast: btf.symbol("bpf_rdonly_cast")?,
            sockaddr: btf.sockaddr_in6.ok_or_else(invalid)?,
            addr: btf.field("bpf_sock_addr_kern.uaddr")?,
            len: btf.field("bpf_sock_addr_kern.uaddrlen")?,
            zone: btf.field("sockaddr_in6.sin6_scope_id")?,
        })
    }

    // user_ip6[] does not include sin6_scope_id. Linux can replace
    // sk_bound_dev_if during a link-local bind even with SO_BINDTODEVICE.
    // Inspect the kernel's copy before __inet6_bind, including port zero
    // with IP_BIND_ADDRESS_NO_PORT where the post-bind hook can be skipped.
    fn check(self, c: &mut Code) {
        c.r(1, 6);
        c.kfunc(self.ctx);
        c.load(W, 1, 0, self.len);
        c.lt(1, i32::from(self.zone) + 4, "address");
        c.load(DW, 1, 0, self.addr);
        c.imm32(2, self.sockaddr);
        c.kfunc(self.cast);
        c.load(W, 1, 0, self.zone);
        c.eq(1, 0, "address");
        c.ner(1, 9, "deny");
        c.label("address");
    }
}

// R6 = bpf_sock_addr, R9 = verified ifindex. Both legacy scopes and the
// per-executable policy use exactly the same endpoint checks.
fn check(c: &mut Code, local: &OwnedFd, v6: bool, scope: Option<Scope>) {
    const KEY: i16 = -24;
    if v6 {
        if let Some(scope) = scope {
            scope.check(c);
        } else {
            // Old wrapper-only kernels without typed casts must not accept
            // an unverifiable link-local zone. Multicast is never in the map.
            c.load(W, 1, 6, 8);
            c.and32(1, 0xc0ff);
            c.eq(1, 0x80fe, "deny");
        }
        for i in [0, 4, 8, 12] {
            c.load(W, 1, 6, 8 + i);
            c.store(W, FP, KEY + i, 1);
        }
    } else {
        c.put(DW, FP, KEY, 0);
        c.put(W, FP, KEY + 8, 0);
        c.load(W, 1, 6, 4);
        c.store(W, FP, KEY + 12, 1);
        c.eq(1, 0, "lookup");
        c.put(W, FP, KEY + 8, MAPPED as i32);
    }
    c.label("lookup");
    slot(c, local);
    c.eq(0, 0, "deny");
    c.r(1, 0);
    c.ptr(2, KEY);
    c.call(LOOKUP);
    c.eq(0, 0, "deny");
    c.load(W, 1, 0, 0);
    c.ner(1, 9, "deny");
    // bind(ANY, 0) is also used before the first DNS send. Only that
    // case may defer device selection to the existing DNS/data hooks.
    c.load(W, 1, 6, 24);
    c.ne(1, 0, "pin");
    c.load(DW, 1, FP, KEY);
    c.ne(1, 0, "pin");
    c.load(DW, 1, FP, KEY + 8);
    c.eq(1, 0, "allow");
    c.label("pin");
    bind_once(c);
    c.label("allow");
    c.ret(1);
    c.label("deny");
    c.ret(0);
}

pub(super) fn wrapper(local: &OwnedFd, index: u32, v6: bool) -> io::Result<Vec<[u8; 8]>> {
    static SCOPE: std::sync::OnceLock<Option<Scope>> = std::sync::OnceLock::new();
    let scope = if v6 {
        *SCOPE.get_or_init(|| Kernel::running().and_then(|k| Scope::resolve(&k)).ok())
    } else {
        None
    };
    let mut c = Code::default();
    c.r(6, 1);
    c.imm32(9, index);
    check(&mut c, local, v6, scope);
    c.finish()
}

impl Hooks<'_> {
    pub(in crate::apps) fn guard_bind(&self, local: &OwnedFd, v6: bool) -> io::Result<Program> {
        let mut c = Code::default();
        c.r(6, 1);
        c.load(DW, 2, 6, 64);
        c.eq(2, 0, "deny");
        sk(&mut c, self.sockets, 2, false);
        c.ne(0, 0, "protected");
        // An inherited non-strict socket is not a new strict listener.
        self.active_task(&mut c, "allow")?;
        c.load(W, 1, 0, 0);
        c.eq(1, STRICT, "deny");
        c.jump("allow");
        c.label("protected");
        c.load(W, 9, 0, 0);
        c.route(self.device, 1, 2);
        c.ner(1, 9, "deny");
        let scope = v6.then(|| Scope::resolve(self.btf)).transpose()?;
        check(&mut c, local, v6, scope);
        let (name, attach) = if v6 { ("nv_bind6", 9) } else { ("nv_bind4", 8) };
        Program::load(name, Hook::Cgroup(self.group, 18, attach), c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtnl::Message;

    fn row(af: u8, ip: &str) -> Message {
        let mut m = Message::new(af);
        m.0.resize(8, 0);
        m.0[4..8].copy_from_slice(&7u32.to_ne_bytes());
        m.addr(1, ip.parse().unwrap());
        m
    }

    #[test]
    fn point_to_point_keeps_only_the_local_endpoint() {
        let mut m = row(V4, "203.0.113.1");
        m.addr(2, "192.0.2.2".parse().unwrap());
        let mapped = "::ffff:192.0.2.2".parse::<std::net::Ipv6Addr>().unwrap();
        assert_eq!(address(&m.0, 7).unwrap(), Some(mapped.octets()));
        assert_eq!(address(&m.0, 8).unwrap(), None);
        let v6 = "fe80::29".parse::<std::net::Ipv6Addr>().unwrap();
        assert_eq!(
            address(&row(V6, "fe80::29").0, 7).unwrap(),
            Some(v6.octets())
        );
    }

    #[test]
    fn never_admit_an_unusable_address_or_a_wildcard_from_netlink() {
        for (af, addr) in [
            (V4, "0.0.0.0"),
            (V4, "127.0.0.56"),
            (V4, "255.255.255.255"),
            (V4, "239.255.255.250"),
            (V6, "::"),
            (V6, "::1"),
            (V6, "ff02::1"),
            (V6, "::ffff:192.0.2.2"),
        ] {
            assert_eq!(address(&row(af, addr).0, 7).unwrap(), None, "{addr}");
        }
        for flag in [DAD_FAILED, TENTATIVE] {
            let mut short = row(V6, "2001:db8::1");
            short.0[2] = flag as u8;
            assert_eq!(address(&short.0, 7).unwrap(), None);
            let mut full = row(V6, "2001:db8::2");
            full.number(8, flag);
            assert_eq!(address(&full.0, 7).unwrap(), None);
        }
    }

    #[test]
    fn broken_local_or_flags_cannot_fall_back_to_the_peer() {
        for key in [2, 8] {
            let mut m = row(V4, "203.0.113.1");
            m.put(key, &[0; 3]);
            assert!(address(&m.0, 7).is_err());
        }
        assert!(address(&[0; 7], 7).is_err());
        assert!(address(&row(V6, "192.0.2.2").0, 7).is_err());
    }
}
