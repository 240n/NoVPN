//! Read Linux's nftables generation counter. A changed or unavailable counter
//! triggers the normal full rule audit. This query cannot modify a rule.
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};

const AF_NETLINK: i32 = 16;
const NETLINK_NETFILTER: i32 = 12;
const REQUEST: u16 = (10 << 8) | 16; // NFNL_SUBSYS_NFTABLES, NFT_MSG_GETGEN
const REPLY: u16 = (10 << 8) | 15; // NFT_MSG_NEWGEN

#[repr(C)]
#[derive(Default)]
struct Address {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn sendto(
        fd: i32,
        buf: *const u8,
        size: usize,
        flags: i32,
        target: *const Address,
        len: u32,
    ) -> isize;
    fn recvfrom(
        fd: i32,
        buf: *mut u8,
        size: usize,
        flags: i32,
        source: *mut Address,
        len: *mut u32,
    ) -> isize;
}

fn parse(data: &[u8]) -> Option<u32> {
    let len = u32::from_ne_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let msg = data.get(..len)?;
    if msg.len() < 20 || msg[4..6] != REPLY.to_ne_bytes() || msg[8..12] != 1u32.to_ne_bytes() {
        return None;
    }
    let mut attrs = &msg[20..];
    while attrs.len() >= 4 {
        let size = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let kind = u16::from_ne_bytes([attrs[2], attrs[3]]) & 0x3fff;
        if size < 4 || size > attrs.len() {
            return None;
        }
        if kind == 1 && size == 8 {
            // NFTA_GEN_ID is a big-endian u32.
            return Some(u32::from_be_bytes(attrs[4..8].try_into().ok()?));
        }
        attrs = attrs.get(((size + 3) & !3)..)?;
    }
    None
}

pub fn current() -> Option<u32> {
    // SAFETY: socket takes integer arguments. File acquires the only copy
    // of a valid descriptor and closes it on every return path.
    let fd = unsafe { socket(AF_NETLINK, 3 | 0x800 | 0x80000, NETLINK_NETFILTER) };
    if fd < 0 {
        return None;
    }
    let sock = unsafe { File::from_raw_fd(fd) };
    let kernel = Address {
        family: AF_NETLINK as u16,
        ..Default::default()
    };
    let mut query = [0u8; 20];
    query[..4].copy_from_slice(&20u32.to_ne_bytes());
    query[4..6].copy_from_slice(&REQUEST.to_ne_bytes());
    query[6..8].copy_from_slice(&1u16.to_ne_bytes()); // NLM_F_REQUEST
    query[8..12].copy_from_slice(&1u32.to_ne_bytes());
    let size = std::mem::size_of::<Address>() as u32;
    // SAFETY: all data is initialised, the address and packet live through
    // the call. Only the local kernel (port 0) receives the request.
    let sent = unsafe {
        sendto(
            sock.as_raw_fd(),
            query.as_ptr(),
            query.len(),
            0,
            &kernel,
            size,
        )
    };
    if sent != 20 || !crate::events::ready(fd, -1, 35).0 {
        return None;
    }
    let mut data = [0u8; 512];
    let mut source = Address::default();
    let mut len = size;
    // SAFETY: the two output buffers are writable for their advertised sizes.
    let read = unsafe { recvfrom(fd, data.as_mut_ptr(), data.len(), 0, &mut source, &mut len) };
    if read <= 0 || len != size || source.pid != 0 || source.family != kernel.family {
        return None;
    }
    parse(&data[..read as usize])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_complete_generation_reply_is_valid() {
        let mut bytes = [0u8; 28];
        bytes[..4].copy_from_slice(&28u32.to_ne_bytes());
        bytes[4..6].copy_from_slice(&REPLY.to_ne_bytes());
        bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
        bytes[20..22].copy_from_slice(&8u16.to_ne_bytes());
        bytes[22..24].copy_from_slice(&1u16.to_ne_bytes());
        bytes[24..28].copy_from_slice(&0x01020304u32.to_be_bytes());
        assert_eq!(parse(&bytes), Some(0x01020304));
        for n in 0..28 {
            assert_eq!(parse(&bytes[..n]), None)
        }
        for index in [0, 4, 8, 20, 22] {
            let mut bad = bytes;
            bad[index] ^= 1;
            assert_eq!(parse(&bad), None)
        }
    }
}
