//! A private destination has no system resolver listening on it. If the
//! direct rules or service disappear, lookup fails even in an existing
//! process. An explicit system/ViaVPN child restores only its own stub.
use std::{fs::File, io::Read};

pub const PRIVATE: &str =
    "# novpn-direct-dns-v1\nnameserver 127.0.0.57\noptions timeout:4 attempts:1\n";

pub fn inherited() -> bool {
    let mut prefix = [0; PRIVATE.len()];
    File::open("/etc/resolv.conf")
        .and_then(|mut f| f.read_exact(&mut prefix))
        .is_ok()
        && prefix == PRIVATE.as_bytes()
}
