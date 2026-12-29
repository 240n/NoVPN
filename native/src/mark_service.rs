//! Root-only, one-shot entry points for the existing NoVPN services. No
//! additional resident process. Never accept a raw cgroup or bpffs path.
use crate::{events, model::number, scan, socket_mark};
use std::io;
use std::path::Path;

pub fn value(raw: &str) -> Option<u32> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok().filter(|n| *n > 0)
    } else {
        number(raw)
    }
}

fn torrent_name(name: &str) -> bool {
    name.strip_prefix("novpn-torrent-")
        .and_then(|s| s.strip_suffix(".scope"))
        .is_some_and(|id| {
            id.len() == 16
                && id
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
}

pub fn run(args: &[String]) -> io::Result<()> {
    if events::user() != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
    let [cmd, raw_uid, raw_ino, params @ ..] = args else {
        return Err(invalid());
    };
    let uid = number(raw_uid).ok_or_else(invalid)?;
    let ino = raw_ino
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == *raw_ino)
        .ok_or_else(invalid)?;
    let folder = Path::new("/sys/fs/cgroup")
        .join(scan::session(uid))
        .join("novpn.slice");
    let pin = Path::new("/sys/fs/bpf").join(format!("novpn-{uid}"));
    match (cmd.as_str(), params) {
        ("--mark-slice", [op, raw_mark]) if op == "attach" => {
            let mark = value(raw_mark).ok_or_else(invalid)?;
            socket_mark::replace(&folder, ino, mark, &pin)
        }
        ("--mark-slice", [op]) if op == "detach" => socket_mark::detach(&folder, ino, &pin),
        ("--mark-slice", [op]) if op == "status" => {
            let id = socket_mark::status(&folder, ino, &pin)?.ok_or(io::ErrorKind::NotFound)?;
            println!("attached (id {id})");
            Ok(())
        }
        ("--mark-torrent", [name, raw_mark, raw_index]) if torrent_name(name) => {
            let mark = value(raw_mark).ok_or_else(invalid)?;
            let index = number(raw_index).ok_or_else(invalid)?;
            socket_mark::restrict_device_dns(&folder.join(name), ino, mark, index, false)
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_single_torrent_scope_is_accepted() {
        let good = "novpn-torrent-1234567890abcdef.scope";
        assert!(torrent_name(good));
        for other in [
            format!("{good}/child"),
            format!("../{good}"),
            good.replace('f', "F"),
            good.replace('f', ""),
            good.replace("torrent", "steam"),
            good.replace('f', "g"),
        ] {
            assert!(!torrent_name(&other));
        }
    }

    #[test]
    fn exact_nonzero_route_mark() {
        for raw in ["", "0", "0x0", "-1", "0x+1", "4294967296", "0x100000000"] {
            assert_eq!(value(raw), None);
        }
        assert_eq!(value("8228"), Some(0x2024));
        assert_eq!(value("0x000000002024"), Some(0x2024));
        assert_eq!(value("0x2024"), Some(0x2024));
        assert_eq!(value("0xFFFFFFFF"), Some(u32::MAX));
    }
}
