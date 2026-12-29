//! Manual SteamPipe checks may only reorder a fresh, validated DNS set.
//! One root-only, boot-local record per authenticated UID. Never accept a
//! host, IP, interface name or file path through this protocol.
use super::{dataplane, resolver::wire};
#[allow(dead_code)]
#[path = "../net_events.rs"]
mod net_events;
use crate::{
    config, invalid, read,
    rtnl::{Attrs, Netlink, V4},
    support,
};
use std::{
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};

pub(super) const COUNT: usize = wire::CHECK_NAMES * wire::CHECK_ADDRESSES;
/// One network generation and up to COUNT u64s in decimal with spaces.
pub(super) const INPUT_LIMIT: usize = 20 + 21 * COUNT;
const LIFETIME: u64 = 600;
fn file(uid: u32) -> String {
    format!("/run/novpn/steam-preferred-{uid}")
}
pub(super) fn clear(uid: u32) -> io::Result<()> {
    support::unlink(file(uid))
}

fn uptime() -> io::Result<u64> {
    let line = read("/proc/uptime")?;
    line.split_once('.')
        .and_then(|(n, _)| n.parse().ok())
        .ok_or_else(invalid)
}

// Nothing in this fingerprint can be used to select a route. Changes to
// either interface, its addresses or the physical gateway retire the hint.
// Run on explicit checks, network events and when applying a live hint.
// A single-address lookup or an unused feature never needs this work.
pub(super) fn generation() -> io::Result<u64> {
    let wan = read(config::UPLINK)?;
    let vpn = dataplane::discover()?;
    if !crate::assignments::iface(&wan) || wan == "lo" || wan == vpn {
        return Err(invalid());
    }
    let mut h = DefaultHasher::new();
    let mut ids = [0; 2];
    fs::metadata(config::UPLINK)?.ino().hash(&mut h);
    for (i, dev) in [&wan, &vpn].into_iter().enumerate() {
        let path = Path::new("/sys/class/net").join(dev);
        if read(path.join("carrier"))? != "1" {
            return Err(invalid());
        }
        dev.hash(&mut h);
        ids[i] = read(path.join("ifindex"))?
            .parse::<u32>()
            .map_err(|_| invalid())?;
        ids[i].hash(&mut h);
        read(path.join("carrier_changes"))?.hash(&mut h);
    }
    let mut addresses = Vec::new();
    Netlink::open()?.dump(22, V4, |row| {
        if row.len() < 8 {
            return Err(invalid());
        }
        let id = u32::from_ne_bytes(row[4..8].try_into().unwrap());
        if ids.contains(&id) {
            let attrs = Attrs::parse(&row[8..])?;
            let ip = attrs.n(2).or_else(|| attrs.n(1)).ok_or_else(invalid)?;
            addresses.push((id, row[1], ip));
        }
        Ok(())
    })?;
    addresses.sort_unstable();
    addresses.hash(&mut h);
    for line in fs::read_to_string("/proc/net/route")?.lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().take(3).collect();
        if fields.first().is_some_and(|x| *x == wan || *x == vpn) {
            fields.hash(&mut h);
        }
    }
    Ok(h.finish().max(1))
}

fn number(s: &str) -> io::Result<u64> {
    s.parse::<u64>()
        .ok()
        .filter(|n| *n != 0 && n.to_string() == s)
        .ok_or_else(invalid)
}
fn parse(input: &str) -> io::Result<(u64, [u64; COUNT])> {
    let mut parts = input.split(' ');
    let generation = number(parts.next().ok_or_else(invalid)?)?;
    let mut keys = [0u64; COUNT];
    for (i, raw) in parts.enumerate() {
        let key = number(raw)?;
        if i >= COUNT || keys.contains(&key) {
            return Err(invalid());
        }
        keys[i] = key;
    }
    Ok((generation, keys))
}

pub(super) fn save(uid: u32, input: &str) -> io::Result<String> {
    let (stamp, keys) = parse(input)?;
    if generation()? != stamp {
        return Err(io::Error::other("Сеть изменилась во время проверки."));
    }
    if keys[0] == 0 {
        clear(uid)?;
    } else {
        support::atomic(file(uid), &format!("{} {input}", uptime()?), 0o600)?;
    }
    Ok("saved\n".to_owned())
}
struct Choice {
    stamp: u64,
    keys: [u64; COUNT],
    seconds: u64,
}
fn decode(raw: &str, now: u64) -> io::Result<Choice> {
    let (when, rows) = raw.split_once(' ').ok_or_else(invalid)?;
    let created = when.parse::<u64>().map_err(|_| invalid())?;
    let age = now
        .checked_sub(created)
        .filter(|age| *age < LIFETIME)
        .ok_or_else(invalid)?;
    let (stamp, keys) = parse(rows)?;
    if keys[0] == 0 {
        return Err(invalid());
    }
    Ok(Choice {
        stamp,
        keys,
        seconds: LIFETIME - age,
    })
}
fn read_choice(uid: u32) -> Option<Choice> {
    let raw = fs::read_to_string(file(uid)).ok()?;
    decode(&raw, uptime().ok()?).ok()
}
fn load(uid: u32) -> Option<Choice> {
    read_choice(uid).filter(|choice| generation().ok() == Some(choice.stamp))
}
pub(super) fn remaining(uid: u32) -> u64 {
    load(uid).map_or(0, |choice| choice.seconds)
}

// Only the privileged parent validates network state. Listen lazily while a
// choice is in use, without a new thread, packet subscription or wake-up.
// A notification, an overrun or an error invalidates the snapshot. We never
// use the contents of a notification or wait on it.
struct Verified {
    stamp: u64,
    uplink: u64,
    events: fs::File,
}
impl Verified {
    fn unchanged(&mut self, stamp: u64) -> bool {
        stamp == self.stamp
            && fs::metadata(config::UPLINK).is_ok_and(|m| m.ino() == self.uplink)
            && self
                .events
                .read(&mut [0])
                .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
    }
}
#[derive(Default)]
pub(super) struct Snapshot(Option<Verified>);
impl Snapshot {
    fn current(&mut self, stamp: u64) -> bool {
        if self.0.as_mut().is_some_and(|s| s.unchanged(stamp)) {
            return true;
        }
        self.0 = None;
        // Subscribe first so a change during the read cannot be lost.
        let events = net_events::routes();
        let uplink = fs::metadata(config::UPLINK).map(|m| m.ino());
        if generation().ok() != Some(stamp) {
            return false;
        }
        if let (Ok(events), Ok(uplink)) = (events, uplink) {
            let mut verified = Verified {
                stamp,
                uplink,
                events,
            };
            if !verified.unchanged(stamp) {
                return false;
            }
            self.0 = Some(verified);
        }
        // Without notifications we can still revalidate on every lookup.
        true
    }
    pub(super) fn bytes(&mut self, uid: u32) -> [u8; COUNT * 8] {
        let mut out = [0; COUNT * 8];
        // Always re-read the choice so that reset, recheck, expiry and
        // removal are effective on the next lookup, even for cached RRs.
        if let Some(choice) = read_choice(uid).filter(|c| self.current(c.stamp)) {
            for (slot, key) in out.as_chunks_mut::<8>().0.iter_mut().zip(choice.keys) {
                slot.copy_from_slice(&key.to_le_bytes());
            }
        } else {
            self.0 = None;
        }
        out
    }
}
pub(super) fn prune(uid: u32, online: bool) {
    if !Path::new(&file(uid)).exists() {
        return;
    }
    if !online || load(uid).is_none() {
        let _ = clear(uid);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_bounded_set_of_numeric_rank_keys() {
        assert_eq!(parse("20").unwrap(), (20, [0; COUNT]));
        let (stamp, keys) = parse("7 1 4 3 2").unwrap();
        assert_eq!(stamp, 7);
        assert_eq!(keys[..4], [1, 4, 3, 2]);
        assert!(keys[4..].iter().all(|n| *n == 0));
        let mut full = u64::MAX.to_string();
        for n in 1..=COUNT {
            full.push_str(&format!(" {}", u64::MAX - n as u64));
        }
        assert_eq!(full.len(), INPUT_LIMIT);
        assert!(parse(&full).is_ok());
        assert!(parse(&(full + " 1")).is_err());
        for bad in [
            "",
            "0",
            "00",
            "1 ",
            "+1",
            "7 22 22",
            "1 0",
            "1 02",
            "12\n1",
            "1 8.8.8.8",
            "2 https://example.com",
            "1 18446744073709551616",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn bounded_monotonic_lifetime() {
        assert!(decode("42 1 2", 41).is_err());
        assert!(decode("42 1", 42).is_err());
        assert_eq!(decode("42 1 2", 42).unwrap().seconds, 600);
        assert_eq!(decode("42 1 2", 641).unwrap().seconds, 1);
        assert_eq!(decode("42 1 2", 641).unwrap().keys[0], 2);
        assert!(decode("42 1 2", 642).is_err());
    }
}
