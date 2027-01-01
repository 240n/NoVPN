//! Strict mode follows the socket, including across SCM_RIGHTS and accept.
//! DNS translation is applied before route lookup. When encryption is on,
//! only the existing private NoVPN resolver can receive a strict DNS packet.
use super::{
    asm::*,
    hooks::{lsm, sk, Hooks},
    linux::{Hook, Program},
    split, STRICT,
};
use std::{io, os::fd::OwnedFd};

pub(super) mod bind;
pub(super) mod wrapper;

const PORT53: i32 = 53u16.to_be() as i32;
const DNS1: u32 = u32::from_ne_bytes([1, 1, 1, 1]);
const DNS2: u32 = u32::from_ne_bytes([1, 0, 0, 1]);
const LOCAL_DNS: u32 = u32::from_ne_bytes([127, 0, 0, 56]);
const LOOPBACK: i32 = 1;

// R6 = bpf_sock_addr, R9 = selected interface. Never transplant a live
// socket from the uplink to loopback or vice versa.
fn bind_once(c: &mut Code) {
    c.load(DW, 2, 6, 64);
    c.eq(2, 0, "deny");
    c.load(W, 1, 2, 0);
    c.eqr(1, 9, "bound");
    c.ne(1, 0, "deny");
    c.store(W, FP, -4, 9);
    c.r(1, 6);
    c.imm(2, 1); // SOL_SOCKET
    c.imm(3, 62); // SO_BINDTOIFINDEX
    c.ptr(4, -4);
    c.imm(5, 4);
    c.call(49); // bpf_setsockopt
    c.ne(0, 0, "deny");
    c.label("bound");
}

/// Check the final header in both directions. Never grant general loopback
/// access, accept fragments, or trust the address before a NAT translation.
fn resolver_packet(c: &mut Code, egress: bool) {
    c.r(1, 6);
    c.imm(2, 0);
    c.ptr(3, -24);
    c.imm(4, 24);
    c.imm(5, 1);
    c.call(68); // bpf_skb_load_bytes_relative, network header
    c.ne(0, 0, "deny");
    c.load(B, 1, FP, -24);
    c.ne(1, 0x45, "deny");
    c.load(H, 1, FP, -18);
    c.and32(1, 0xff3f);
    c.ne(1, 0, "deny");
    c.load(B, 1, FP, -15);
    c.eq(1, 6, "dns_header");
    c.ne(1, 17, "deny");
    c.label("dns_header");
    c.load(W, 1, FP, if egress { -8 } else { -12 });
    c.ne32(1, LOCAL_DNS, "deny");
    c.load(H, 1, FP, if egress { -2 } else { -4 });
    c.ne(1, PORT53, "deny");
}

// The resolved service, nscd, Avahi and the system bus may make network
// requests on behalf of an unprivileged client. Filter the actual peer's
// address, not the caller's spelling (a symlink may name the same socket).
const BROKERS: [(&[u8], &str); 8] = [
    (b"/run/systemd/resolve/", "resolve"),
    (b"/run/nscd/", "nscd"),
    (b"/run/dbus/system_bus_socket\0", "dbus"),
    (b"/run/avahi-daemon/", "avahi"),
    (b"/var/run/systemd/resolve/", "var_resolve"),
    (b"/var/run/nscd/", "var_nscd"),
    (b"/var/run/dbus/system_bus_socket\0", "var_dbus"),
    (b"/var/run/avahi-daemon/", "var_avahi"),
];
fn prefix(c: &mut Code, base: i16, mut data: &[u8], next: &'static str) {
    let mut at = base;
    while !data.is_empty() {
        let (size, n) = match data.len() {
            1 => (B, 1),
            2 | 3 => (H, 2),
            4..=7 => (W, 4),
            _ => (DW, 8),
        };
        let mut bytes = [0u8; 8];
        bytes[..n].copy_from_slice(&data[..n]);
        c.load(size, 1, FP, at);
        c.wide(2, u64::from_le_bytes(bytes));
        c.ner(1, 2, next);
        data = &data[n..];
        at += n as i16;
    }
    c.jump("blocked");
    c.label(next);
}
fn option_guard(sockets: Option<&OwnedFd>) -> Code {
    let mut c = Code::default();
    c.r(6, 1);
    c.load(W, 1, 6, 24);
    c.ne(1, 1, "allow"); // SOL_SOCKET
    c.load(W, 1, 6, 28);
    c.eq(1, 25, "check"); // SO_BINDTODEVICE
    c.eq(1, 62, "check"); // SO_BINDTOIFINDEX
    c.ne(1, 36, "allow"); // SO_MARK
    c.label("check");
    if let Some(map) = sockets {
        c.load(DW, 2, 6, 0);
        c.eq(2, 0, "allow");
        sk(&mut c, map, 2, false);
        c.eq(0, 0, "allow");
    }
    c.ret(0);
    c.label("allow");
    c.ret(1);
    c
}

enum PeerFilter {
    Steam,
    Strict,
    // Role is preserved in R8 only in the combined hook.
    Combined,
}
impl Hooks<'_> {
    /// R7 must hold the actual peer sock. Also used for connected AF_UNIX
    /// descriptors inherited from a non-strict launcher.
    fn unix_peer(&self, c: &mut Code, filter: PeerFilter) -> io::Result<()> {
        // struct unix_sock embeds struct sock at its beginning.
        if self.btf.field("unix_sock.sk")? != 0 {
            return Err(crate::invalid());
        }
        c.r(3, 7);
        c.add(3, self.btf.field("unix_sock.addr")?.into());
        c.ptr(1, -8);
        c.imm(2, 8);
        c.call(READ);
        c.ne(0, 0, "blocked");
        c.load(DW, 3, FP, -8);
        c.eq(3, 0, "pass"); // unnamed socketpair
        c.add(3, i32::from(self.btf.field("unix_address.name")?) + 2); // sa_family_t
        const PATH: i16 = -64;
        for i in (0..40).step_by(8) {
            c.put(DW, FP, PATH + i, 0)
        }
        c.ptr(1, PATH);
        c.imm(2, 40);
        c.call(READ_STRING);
        c.negative(0, "blocked");
        for (path, next) in BROKERS {
            if next.contains("dbus") || next.contains("avahi") {
                match filter {
                    PeerFilter::Steam => continue,
                    PeerFilter::Strict => (),
                    PeerFilter::Combined => c.eq(8, split::CLIENT, next),
                }
            }
            prefix(c, PATH, path, next)
        }
        c.label("pass");
        c.ret(0);
        // ECONNREFUSED means UNAVAIL to nss-resolve. glibc can now use
        // nss-dns through the verified socket path, just like with no stub.
        c.label("blocked");
        c.ret(-111);
        Ok(())
    }
    // Without a wrapper there is no per-process resolver environment.
    // Let libc fall back to DNS over its own marked socket. The existing
    // NoVPN DNS rules select the direct stub (also for encrypted DNS).
    pub(super) fn direct_dns(&self) -> io::Result<Program> {
        self.stub_dns(super::ROUTED, "nv_direct_dns")
    }
    pub(super) fn client_dns(&self) -> io::Result<Program> {
        self.stub_dns(super::split::CLIENT, "nv_split_ipc")
    }
    fn stub_dns(&self, role: i32, name: &'static str) -> io::Result<Program> {
        let mut c = lsm(24);
        c.load(DW, 7, 1, 8);
        self.active_task(&mut c, "pass")?;
        c.load(W, 1, 0, 0);
        c.ne(1, role, "pass");
        self.unix_peer(&mut c, PeerFilter::Steam)?;
        Program::load(
            name,
            Hook::Lsm(self.btf.symbol("bpf_lsm_unix_stream_connect")?),
            c,
        )
    }
    fn broker(&self, dgram: bool) -> io::Result<Program> {
        let mut c = lsm(if dgram { 16 } else { 24 });
        c.load(DW, 7, 1, 8); // other socket
        self.active_task(&mut c, "pass")?;
        c.load(W, 1, 0, 0);
        if dgram {
            c.ne(1, STRICT, "pass");
            c.load(DW, 7, 7, self.btf.field("socket.sk")?);
            c.eq(7, 0, "blocked");
            self.unix_peer(&mut c, PeerFilter::Strict)?;
        } else {
            c.r(8, 1);
            c.eq(1, split::CLIENT, "inspect");
            c.ne(1, STRICT, "pass");
            c.label("inspect");
            self.unix_peer(&mut c, PeerFilter::Combined)?;
        }
        let (name, symbol) = if dgram {
            ("nv_unix_dgram", "bpf_lsm_unix_may_send")
        } else {
            ("nv_unix_stream", "bpf_lsm_unix_stream_connect")
        };
        Program::load(name, Hook::Lsm(self.btf.symbol(symbol)?), c)
    }
    fn dns(&self, name: &'static str, attach: u32, v6: bool, reverse: bool) -> io::Result<Program> {
        let mut c = Code::default();
        c.r(6, 1);
        c.load(W, 1, 6, 24);
        // Unconnected UDP sockets may be reused for non-DNS packets.
        // Clear an old translation before forwarding such a packet.
        let outgoing4 = !reverse && !v6;
        if !outgoing4 {
            c.ne(1, PORT53, "allow");
        }
        c.load(DW, 2, 6, 64);
        c.eq(2, 0, "allow");
        sk(&mut c, self.sockets, 2, false);
        c.eq(0, 0, "allow");
        if v6 {
            // No IPv6 upstream is currently approved by novpn --torrent.
            // Do not let a v6-only stub fall through to the VPN.
            c.ret(0);
        } else if reverse {
            // Preserve the DNS source expected by unconnected clients.
            c.load(W, 1, 6, 4);
            c.imm32(2, LOCAL_DNS);
            c.eqr(1, 2, "restore");
            c.ne32(1, DNS1, "allow");
            c.label("restore");
            c.load(W, 1, 0, 4);
            c.eq(1, 0, "allow");
            c.store(W, 6, 4, 1);
        } else {
            // R7: socket-local record, R8: original DNS peer (zero for
            // ordinary data), R9: the *one* interface allowed for this fd.
            c.r(7, 0);
            c.load(W, 9, 7, 0);
            c.imm(8, 0);
            c.load(W, 1, 6, 24);
            c.ne(1, PORT53, "bind");
            c.load(W, 8, 6, 4);
            c.ne(8, 0, "select");
            c.imm32(8, DNS1);
            c.label("select");
            c.tagged_route(self.device, 1, 2);
            c.r(3, 1);
            c.and32(3, i32::MAX);
            c.ner(3, 9, "deny");
            c.negative(1, "private_dns");
            c.jump("bind");
            c.label("private_dns");
            c.imm(9, LOOPBACK);
            c.label("bind");
            bind_once(&mut c);
            c.store(W, 7, 4, 8);
            c.eq(8, 0, "allow");
            c.imm32(2, LOCAL_DNS);
            c.eq(9, LOOPBACK, "translate");
            c.imm32(2, DNS2);
            c.eqr(8, 2, "allow");
            c.imm32(2, DNS1);
            c.label("translate");
            c.store(W, 6, 4, 2);
            c.jump("allow");
            c.label("deny");
            c.ret(0);
        }
        c.label("allow");
        c.ret(1);
        Program::load(name, Hook::Cgroup(self.group, 18, attach), c)
    }
    fn options(&self) -> io::Result<Program> {
        let c = option_guard(Some(self.sockets));
        Program::load("nv_options", Hook::Cgroup(self.group, 25, 22), c)
    }
    /// A process may inherit an already connected DNS socket from its
    /// launcher. That fd predates our socket-create hook. Reject use of
    /// Internet sockets without this session's strict storage in strict tasks.
    fn inherited(&self, connect: bool) -> io::Result<Program> {
        let mut c = lsm(24);
        self.active_task(&mut c, "allow")?;
        c.load(W, 1, 0, 0);
        c.ne(1, STRICT, "allow");
        c.load(DW, 7, 6, self.btf.field("socket.sk")?);
        c.eq(7, 0, "allow");
        let off = self
            .btf
            .field("sock.__sk_common")?
            .checked_add(self.btf.field("sock_common.skc_family")?)
            .ok_or_else(crate::invalid)?;
        c.load(H, 1, 7, off);
        if !connect {
            c.eq(1, 1, "unix");
        }
        c.eq(1, 2, "inet");
        c.ne(1, 10, "allow");
        c.label("inet");
        sk(&mut c, self.sockets, 7, false);
        c.eq(0, 0, "reject");
        c.label("allow");
        c.ret(0);
        c.label("reject");
        c.ret(-13);
        if !connect {
            c.label("unix");
            c.r(3, 7);
            c.add(3, self.btf.field("unix_sock.peer")?.into());
            c.ptr(1, -8);
            c.imm(2, 8);
            c.call(READ);
            c.ne(0, 0, "blocked");
            c.load(DW, 7, FP, -8);
            c.eq(7, 0, "pass");
            self.unix_peer(&mut c, PeerFilter::Strict)?;
        }
        let (name, symbol) = if connect {
            ("nv_dial", "bpf_lsm_socket_connect")
        } else {
            ("nv_use", "bpf_lsm_socket_sendmsg")
        };
        Program::load(name, Hook::Lsm(self.btf.symbol(symbol)?), c)
    }
    fn packets(&self, egress: bool) -> io::Result<Program> {
        let mut c = Code::default();
        c.r(6, 1);
        c.load(DW, 1, 6, 168);
        c.eq(1, 0, "allow"); // __sk_buff.sk
        c.call(95);
        c.eq(0, 0, "allow"); // bpf_sk_fullsock
        c.load(W, 8, 0, 16);
        c.lt(8, split::TAG + split::CLIENT, "not_split");
        c.gt(8, split::TAG + split::VPN, "not_split");
        if egress {
            super::dataplane::verify(&mut c, self.device, self.tunnel);
        } else {
            c.jump("allow");
        }
        c.label("not_split");
        c.load(W, 7, 6, 40); // actual __sk_buff.ifindex
        c.load(W, 1, 0, 0);
        // Unbound, unmarked sockets can never be strict. The options hook
        // prevents removing either property from a protected socket.
        c.ne(1, 0, "bound");
        c.eq(8, 0, "allow");
        c.label("bound");
        sk(&mut c, self.sockets, 0, false);
        c.eq(0, 0, "allow");
        c.load(W, 9, 0, 0);
        c.eq(7, LOOPBACK, "local");
        c.ner(9, 7, "deny");
        if egress {
            // Validate the final destination after DNAT. Binding alone may
            // otherwise send a translated loopback address out on a real NIC.
            c.load(W, 8, 0, 4);
            c.tagged_route(self.device, 1, 2);
            c.r(3, 1);
            c.and32(3, i32::MAX);
            c.ner(3, 7, "deny");
            c.eq(8, 0, "allow");
            // An unencrypted DNS socket opened before the switch must
            // stop immediately, even if the redirect table is absent.
            c.negative(1, "deny");
            c.r(1, 6);
            c.imm(2, 16);
            c.ptr(3, -8);
            c.imm(4, 4);
            c.imm(5, 1);
            c.call(68); // bpf_skb_load_bytes_relative, network header
            c.ne(0, 0, "deny");
            c.load(W, 1, FP, -8);
            c.ne32(8, DNS2, "primary");
            c.ne32(1, DNS2, "deny");
            c.jump("allow");
            c.label("primary");
            c.ne32(1, DNS1, "deny");
        }
        c.jump("allow");
        c.label("local");
        c.load(W, 8, 0, 4);
        c.eq(8, 0, "deny");
        c.tagged_route(self.device, 1, 2);
        c.or32(9, i32::MIN);
        c.ner(1, 9, "deny");
        resolver_packet(&mut c, egress);
        c.label("allow");
        c.ret(1);
        c.label("deny");
        c.ret(0);
        Program::load(
            if egress { "nv_egress" } else { "nv_ingress" },
            Hook::Cgroup(self.group, 8, egress as u32),
            c,
        )
    }
    pub(super) fn protections(&self, local: &OwnedFd) -> io::Result<Vec<Program>> {
        Ok(vec![
            self.guard_bind(local, false)?,
            self.guard_bind(local, true)?,
            self.dns("nv_connect4", 10, false, false)?,
            self.dns("nv_send4", 14, false, false)?,
            self.dns("nv_recv4", 19, false, true)?,
            self.dns("nv_peer4", 29, false, true)?,
            self.dns("nv_connect6", 11, true, false)?,
            self.dns("nv_send6", 15, true, false)?,
            self.broker(false)?,
            self.broker(true)?,
            self.options()?,
            self.packets(true)?,
            self.packets(false)?,
            self.inherited(true)?,
            self.inherited(false)?,
        ])
    }
}
