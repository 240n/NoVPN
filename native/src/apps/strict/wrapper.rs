//! DNS address translation for a single verified --torrent scope.
//! No DNS payload parsing, PID lookup, background work or shared stub.
use super::{bind, bind_once, resolver_packet, DNS1, LOCAL_DNS, LOOPBACK, PORT53};
use crate::{
    apps::{asm::*, hooks::sk, linux},
    socket_mark::{ResolverPeers, WrapperDns},
};
use std::{io, os::fd::OwnedFd};

const STUB: u32 = u32::from_ne_bytes([127, 0, 0, 53]);

// Legacy --torrent runs in its own cgroup. Programs need no process
// classification here. Translate the hard-coded resolved stub only, before
// route lookup, without ever letting a packet reach the system resolver.
pub(crate) fn wrapper_dns(uid: u32, index: u32, secure: bool) -> io::Result<WrapperDns> {
    let sockets = linux::storage(&linux::types()?, true)?;
    let local = bind::wrapper_index(uid, index)?;
    let ipv6 = crate::policy::families().any(|f| f == crate::rtnl::V6);
    Ok(WrapperDns {
        secure,
        options: super::option_guard(None).finish()?,
        ingress: wrapper_packets(index, secure, false)?,
        egress: wrapper_packets(index, secure, true)?,
        ipv4: wrapper_peers(&sockets, &local, index, secure, false)?,
        ipv6: ipv6
            .then(|| wrapper_peers(&sockets, &local, index, secure, true))
            .transpose()?,
        _local: local,
        _sockets: sockets,
    })
}

// An AF_INET6 socket can address the same IPv4 resolver. Require the exact
// ::ffff:0:0/96 prefix before accessing the IPv4 suffix of user_ip6.
fn ipv4_offset(c: &mut Code, v6: bool, native: &'static str) -> i16 {
    if !v6 {
        return 4; // user_ip4
    }
    c.load(W, 2, 6, 8);
    c.ne(2, 0, native);
    c.load(W, 2, 6, 12);
    c.ne(2, 0, native);
    c.load(W, 2, 6, 16);
    c.ne32(2, u32::from_ne_bytes([0, 0, 255, 255]), native);
    20
}

fn wrapper_peers(
    sockets: &OwnedFd,
    local: &OwnedFd,
    index: u32,
    secure: bool,
    v6: bool,
) -> io::Result<ResolverPeers> {
    let target = if secure { LOCAL_DNS } else { DNS1 };
    let mut reply = Code::default();
    reply.r(6, 1);
    reply.load(W, 1, 6, 24);
    reply.ne(1, PORT53, "allow");
    let address = ipv4_offset(&mut reply, v6, "allow");
    reply.load(W, 1, 6, address);
    reply.ne32(1, target, "allow");
    reply.load(DW, 2, 6, 64);
    reply.eq(2, 0, "allow");
    sk(&mut reply, sockets, 2, false);
    reply.eq(0, 0, "allow");
    reply.load(W, 1, 0, 4);
    reply.ne32(1, STUB, "allow");
    reply.store(W, 6, address, 1);
    reply.label("allow");
    reply.ret(1);
    Ok(ResolverPeers {
        bind: bind::wrapper(local, index, v6)?,
        connect: wrapper_request(sockets, index, secure, v6, false)?,
        send: wrapper_request(sockets, index, secure, v6, true)?,
        reply: reply.finish()?,
    })
}

fn wrapper_request(
    sockets: &OwnedFd,
    index: u32,
    secure: bool,
    v6: bool,
    send: bool,
) -> io::Result<Vec<[u8; 8]>> {
    let target = if secure { LOCAL_DNS } else { DNS1 };
    let mut c = Code::default();
    c.r(6, 1);
    c.load(W, 1, 6, 24);
    if secure {
        c.imm32(9, index);
    }
    let address = ipv4_offset(&mut c, v6, if secure { "native6" } else { "allow" });
    c.load(W, 8, 6, address);
    c.ne(1, PORT53, "data");
    c.eq(8, STUB as i32, "dns");
    c.ne32(8, target, if secure { "deny" } else { "data" });
    c.imm(8, 0); // Reusing a socket for the real address clears the alias.
    c.label("dns");
    if secure {
        c.imm(9, LOOPBACK);
    }
    c.jump("bind");
    c.label("data");
    // A socket bound to a physical device can actually transmit to 127/8.
    c.and32(8, 0xff);
    c.eq(8, 127, "deny");
    if secure {
        if v6 {
            c.jump("bind");
            c.label("native6");
            // Only the private IPv4 resolver is authorized in TLS mode.
            c.eq(1, PORT53, "deny");
            c.imm(8, 0);
        }
        c.label("bind");
        bind_once(&mut c);
        c.ne(9, LOOPBACK, "allow");
    } else {
        // Plain sockets were bound to the verified uplink at creation.
        c.ret(1);
        c.label("bind");
    }
    c.load(DW, 2, 6, 64);
    c.eq(2, 0, "deny");
    if send {
        // An explicit sendto on a connected UDP socket must not change
        // the identity of its existing peer, even if both map to one IP.
        c.imm(7, 0);
        c.load(W, 1, 2, 48); // bpf_sock.dst_port
        c.ne(1, PORT53, "lookup");
        c.load(W, 1, 2, 52); // bpf_sock.dst_ip4
        c.ne32(1, target, "lookup");
        c.imm(7, 1);
        if !v6 {
            // Linux sends a connected dual-stack datagram through UDP4
            // with the already translated peer. Keep the saved alias.
            c.ne(8, 0, "lookup");
            c.load(W, 1, 2, 4); // bpf_sock.family
            c.eq(1, 10, "allow");
        }
        c.label("lookup");
    }
    c.eq(8, 0, "existing");
    sk(&mut c, sockets, 2, true);
    c.eq(0, 0, "deny");
    c.jump("save");
    c.label("existing");
    sk(&mut c, sockets, 2, false);
    c.eq(0, 0, "allow");
    c.label("save");
    if send {
        c.eq(7, 0, "update");
        c.load(W, 1, 0, 4);
        c.ner(1, 8, "deny");
        c.label("update");
    }
    c.store(W, 0, 4, 8);
    c.eq(8, 0, "allow");
    c.imm32(1, target);
    c.store(W, 6, address, 1);
    c.label("allow");
    c.ret(1);
    c.label("deny");
    c.ret(0);
    c.finish()
}

fn wrapper_packets(index: u32, secure: bool, egress: bool) -> io::Result<Vec<[u8; 8]>> {
    let mut c = Code::default();
    c.r(6, 1);
    c.load(W, 1, 6, 40); // __sk_buff.ifindex
    if secure {
        c.ne(1, LOOPBACK, "physical");
        resolver_packet(&mut c, egress);
        c.jump("allow");
        c.label("physical");
    }
    c.ne(1, index as i32, "deny");
    if egress {
        // Check the actual IPv4 header after DNAT, including IPv4-mapped
        // sockets. Read directly from the skb without a helper per packet.
        c.load(W, 1, 6, 16); // __sk_buff.protocol
        c.ne(1, 0x0800u16.to_be() as i32, "allow");
        c.load(W, 2, 6, 76); // data
        c.load(W, 3, 6, 80); // data_end
        c.r(1, 2);
        c.add(1, 20);
        c.gt_reg(1, 3, "deny");
        c.load(B, 1, 2, 16); // first byte of daddr
        c.eq(1, 127, "deny");
    }
    c.label("allow");
    c.ret(1);
    c.label("deny");
    c.ret(0);
    c.finish()
}
