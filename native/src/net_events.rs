//! Linux multicast kernel notifications only. No packet, neighbour, socket or
//! connection-tracking subscription. No address or message content is logged.
use std::ffi::c_int;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};

const AF_NETLINK: u16 = 16;
const NETLINK_ROUTE: i32 = 0;
const NETLINK_NETFILTER: i32 = 12;
// linux/rtnetlink.h: LINK, IPv4/IPv6 IFADDR, ROUTE and RULE (RTNLGRP_IPV6_RULE=19).
const ROUTE_GROUPS: u32 = 1 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | (1 << 18);
const NFT_GROUP: u32 = 1 << (7 - 1); // NFNLGRP_NFTABLES
const MSG_TRUNC: c_int = 0x20;
const ENOBUFS: i32 = 105;

#[repr(C)]
#[derive(Default)]
struct Address {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}
unsafe extern "C" {
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const Address, len: u32) -> c_int;
    fn recvfrom(
        fd: c_int,
        data: *mut u8,
        size: usize,
        flags: c_int,
        addr: *mut Address,
        len: *mut u32,
    ) -> isize;
}

fn subscribe(protocol: i32, groups: u32) -> io::Result<File> {
    // SAFETY: SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC. Take sole ownership on success.
    let fd = unsafe { socket(AF_NETLINK.into(), 3 | 0x800 | 0x80000, protocol) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let addr = Address {
        family: AF_NETLINK,
        groups,
        ..Address::default()
    };
    // SAFETY: a live, fully initialised sockaddr_nl and its exact size.
    if unsafe { bind(fd, &addr, size_of::<Address>() as u32) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

pub fn routes() -> io::Result<File> {
    subscribe(NETLINK_ROUTE, ROUTE_GROUPS)
}
pub fn firewall() -> io::Result<File> {
    subscribe(NETLINK_NETFILTER, NFT_GROUP)
}

fn attribute(mut bytes: &[u8], want: u16) -> Option<&[u8]> {
    while bytes.len() >= 4 {
        let n = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        let key = u16::from_ne_bytes([bytes[2], bytes[3]]) & 0x3fff;
        if n < 4 || n > bytes.len() {
            return None;
        }
        if key == want {
            return Some(&bytes[4..n]);
        }
        bytes = bytes.get(((n + 3) & !3)..)?;
    }
    None
}

fn route_event(kind: u16, body: &[u8]) -> bool {
    match kind {
        16 | 17 | 20 | 21 | 25 | 33 => true, // link, address, route/rule removal
        // New routes and rules owned by our worker do not require another
        // pass. Always repair removals, including ones tagged with our proto.
        24 => body.get(5) != Some(&242), // rtmsg.rtm_protocol
        32 => body.get(12..).and_then(|b| attribute(b, 21)) != Some(&[242]), // FRA_PROTOCOL
        _ => false,
    }
}

fn nft_event(kind: u16, body: &[u8]) -> bool {
    // NFT_MSG_DEL{TABLE,CHAIN,RULE,SET,SETELEM} and matching DESTROY requests.
    // In particular, ignore NEWGEN, unrelated tables and dynamic set traffic.
    // A replacement may arrive as NEWCHAIN or NEWRULE with no net
    // change in count. Listen to those only on our static split tables.
    // NEWSETELEM (normal DNS answers) must never wake maintenance.
    let replacement = matches!(kind & 255, 3 | 6);
    if kind >> 8 != 10 || !(replacement || matches!(kind & 255, 2 | 5 | 8 | 11 | 14 | 26..=30)) {
        return false;
    }
    let Some(attrs) = body.get(4..) else {
        return true;
    };
    // The first attribute ID is NAME for a table, TABLE for the other objects.
    let table = attribute(attrs, 1);
    if replacement && !table.is_some_and(|s| s.starts_with(b"nv_split_")) {
        return false;
    }
    match table {
        Some(b"novpn_dns\0" | b"novpn_dot\0") | None => true,
        Some(value) if value.starts_with(b"nv_split_") => value
            .strip_prefix(b"nv_split_")
            .and_then(|v| v.strip_suffix(&[0]))
            .is_some_and(|id| {
                !id.is_empty() && id.len() <= 10 && id.iter().all(u8::is_ascii_digit)
            }),
        Some(b"novpn\0") => {
            // Game-specific chains have their own observer. A table deletion,
            // session or base-chain flush still needs the main repair path.
            if matches!(kind & 255, 5 | 8 | 27 | 28) {
                let name = attribute(attrs, if matches!(kind & 255, 5 | 27) { 3 } else { 2 });
                if name.is_some_and(|s| s.starts_with(b"steam")) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

fn changed(mut bytes: &[u8], nft: bool) -> bool {
    // A datagram can carry multiple aligned nlmsghdr records. If a batch is
    // damaged or the receive queue overran, re-read authoritative state once.
    while !bytes.is_empty() {
        if bytes.len() < 16 {
            return true;
        }
        let n = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
        if n < 16 || n > bytes.len() {
            return true;
        }
        let kind = u16::from_ne_bytes([bytes[4], bytes[5]]);
        let body = &bytes[16..n];
        if matches!(kind, 2 | 4)
            || if nft {
                nft_event(kind, body)
            } else {
                route_event(kind, body)
            }
        {
            return true;
        }
        bytes = bytes.get(((n + 3) & !3)..).unwrap_or_default();
    }
    false
}

pub fn drain(file: &File, nft: bool) -> io::Result<bool> {
    let mut buffer = [0u8; 65536];
    let mut dirty = false;
    // Keep serving other descriptors and deadlines under a sustained burst.
    for _ in 0..64 {
        let mut from = Address::default();
        let mut len = size_of::<Address>() as u32;
        // SAFETY: all output buffers are valid for their supplied lengths.
        let n = unsafe {
            recvfrom(
                file.as_raw_fd(),
                buffer.as_mut_ptr(),
                buffer.len(),
                MSG_TRUNC,
                &mut from,
                &mut len,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if e.raw_os_error() == Some(ENOBUFS) {
                dirty = true;
                continue;
            }
            return Err(e);
        }
        if len != size_of::<Address>() as u32 || from.family != AF_NETLINK || from.pid != 0 {
            continue;
        }
        dirty |= n as usize > buffer.len() || changed(&buffer[..n as usize], nft);
    }
    Ok(dirty)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn msg(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut v = vec![0; 16];
        v[0..4].copy_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        v[4..6].copy_from_slice(&kind.to_ne_bytes());
        v.extend_from_slice(body);
        v.resize((v.len() + 3) & !3, 0);
        v
    }
    fn attr(id: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&id.to_ne_bytes());
        v.extend_from_slice(data);
        v.resize((v.len() + 3) & !3, 0);
        v
    }
    #[test]
    fn route_notifications_skip_own_additions_but_repair_deletions() {
        for k in [16, 17, 20, 21, 24, 25, 32, 33] {
            assert!(changed(&msg(k, &[0; 16]), false));
        }
        for k in [18, 22, 26, 28, 29, 30, 34] {
            assert!(!changed(&msg(k, &[0; 16]), false));
        }
        let mut rt = [0; 12];
        rt[5] = 242;
        assert!(!changed(&msg(24, &rt), false));
        assert!(changed(&msg(25, &rt), false));
        let rule = [vec![0; 12], attr(21, &[242])].concat();
        assert!(!changed(&msg(32, &rule), false));
        assert!(changed(&msg(33, &rule), false));
        assert!(changed(&[msg(24, &rt), msg(33, &rule)].concat(), false));
    }
    #[test]
    fn nft_notices_are_scoped_to_our_tables() {
        let m = |k: u16, t: &[u8], c: &[u8]| {
            msg(
                0xa00 + k,
                &[vec![1, 0, 0, 0], attr(1, t), attr(2, c)].concat(),
            )
        };
        for k in [2, 5, 8, 11, 14, 26, 27, 28, 29, 30] {
            assert!(changed(&m(k, b"novpn\0", b"session\0"), true));
            assert!(changed(&m(k, b"novpn_dns\0", b"guard\0"), true));
            assert!(changed(&m(k, b"novpn_dot\0", b"protect\0"), true));
            assert!(!changed(&m(k, b"novpn_other\0", b"session\0"), true));
            assert!(changed(&m(k, b"nv_split_1000\0", b"choose\0"), true));
            assert!(!changed(&m(k, b"nv_split_other\0", b"choose\0"), true));
        }
        assert!(!changed(&m(8, b"novpn\0", b"steam1000\0"), true));
        for k in [3, 6] {
            assert!(changed(&m(k, b"nv_split_1000\0", b"choose\0"), true));
            assert!(!changed(&m(k, b"nv_split_x\0", b"choose\0"), true));
            assert!(!changed(&m(k, b"novpn_dns\0", b"guard\0"), true));
        }
        assert!(!changed(&m(12, b"nv_split_1000\0", b"aliases\0"), true));
        for k in [0, 1, 3, 6, 9, 12, 15, 16] {
            assert!(!changed(&m(k, b"novpn\0", b""), true));
        }
    }
    #[test]
    fn lost_or_truncated_notifications_invalidate_the_snapshot() {
        assert!(changed(&msg(4, &[]), false));
        assert!(changed(&msg(2, &[]), true));
        let msg = msg(0xa02, &[1; 24]);
        for n in 1..msg.len() {
            assert!(changed(&msg[..n], true));
        }
        let mut malformed = msg;
        malformed[..4].fill(0);
        assert!(changed(&malformed, true));
    }
}
