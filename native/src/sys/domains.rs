//! Resolve only configured exceptions and publish one deadline, never a
//! background domain scanner. Slow resolver calls cannot block route repair.
use crate::{
    config::Prefix,
    invalid,
    json::{quote, Document},
    read, store, unlink,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const PERIOD: u64 = 300;
const STALE: u64 = 1800;
const CACHE: &str = "/run/novpn/domains.json";
const DEADLINE: &str = "/run/novpn/domains.next";

fn public(addr: IpAddr) -> bool {
    if addr.is_unspecified() || addr.is_multicast() || addr.is_loopback() {
        return false;
    }
    match addr {
        IpAddr::V4(a) => {
            let [x, y, z, t] = a.octets();
            !(a.is_private()
                || a.is_link_local()
                || a.is_documentation()
                || x == 0
                || x >= 240
                || (x == 100 && (64..128).contains(&y))
                || (x == 198 && (18..=19).contains(&y))
                || ([x, y, z] == [192, 0, 0] && t != 9 && t != 10))
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            if a.to_ipv4_mapped().is_some()
                || a.is_unicast_link_local()
                || a.is_unique_local()
                || s[..3] == [0x64, 0xff9b, 1]
                || s[..4] == [0x100, 0, 0, 0]
                || s[..2] == [0x2001, 0xdb8]
                || s[0] == 0x2002
                || (s[0] == 0x3fff && s[1] < 0x1000)
            {
                return false;
            }
            if s[0] == 0x2001 && s[1] < 512 {
                return (s[1] == 1 && s[2..7] == [0; 5] && matches!(s[7], 1 | 2))
                    || s[1] == 3
                    || s[1..3] == [4, 0x112]
                    || (32..64).contains(&s[1]);
            }
            true
        }
    }
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Record {
    checked: u64,
    updated: u64,
    stale: bool,
    addresses: BTreeSet<IpAddr>,
}
pub type Records = BTreeMap<String, Record>;
fn recent(now: u64, then: u64, ttl: u64) -> bool {
    then > 0 && now >= then && now - then < ttl
}
pub fn load(names: &[String]) -> io::Result<Records> {
    let mut records = Records::new();
    if names.is_empty() {
        return Ok(records);
    }
    let text = read(CACHE)?;
    if text.is_empty() {
        return Ok(records);
    }
    // A corrupt cache is disposable. Never propagate unvalidated cached
    // addresses to nftables, or let a stale domain prevent boot.
    if text.len() > 128 * 1024 {
        return Ok(records);
    }
    let Ok(doc) = Document::parse(&text) else {
        return Ok(records);
    };
    for name in names {
        let r = doc.root().get(name);
        let a = r.get("addresses");
        if !a.is_array() || a.array().len() > 24 {
            continue;
        }
        let (Some(checked), Some(updated)) = (r.get("checked").number(), r.get("updated").number())
        else {
            continue;
        };
        records.insert(
            name.clone(),
            Record {
                checked,
                updated,
                stale: r.get("stale").truth(),
                addresses: a
                    .array()
                    .filter_map(|v| v.text()?.parse::<IpAddr>().ok())
                    .filter(|ip| public(*ip))
                    .collect(),
            },
        );
    }
    Ok(records)
}
pub fn valid(old: &Records, now: u64) -> Records {
    old.iter()
        .filter(|(_, r)| recent(now, r.updated, STALE))
        .map(|(n, r)| (n.clone(), r.clone()))
        .collect()
}

fn answers(todo: Vec<String>) -> BTreeMap<String, BTreeSet<IpAddr>> {
    if todo.is_empty() {
        return BTreeMap::new();
    }
    let count = todo.len().min(8);
    let limit = Instant::now() + Duration::from_secs(3 * todo.len().div_ceil(8) as u64);
    let queue = Arc::new(Mutex::new(todo.into_iter()));
    let (tx, rx) = mpsc::channel();
    for _ in 0..count {
        let queue = Arc::clone(&queue);
        let tx = tx.clone();
        let _ = std::thread::Builder::new().spawn(move || {
            while let Some(name) = queue.lock().ok().and_then(|mut q| q.next()) {
                if Instant::now() >= limit {
                    break;
                }
                let result = (name.as_str(), 0)
                    .to_socket_addrs()
                    .into_iter()
                    .flatten()
                    .map(|a| a.ip())
                    .filter(|ip| public(*ip))
                    .take(256)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .take(24)
                    .collect();
                if tx.send((name, result)).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    let mut result = BTreeMap::new();
    while let Ok((name, ips)) = rx.recv_timeout(limit.saturating_duration_since(Instant::now())) {
        result.insert(name, ips);
    }
    result
}
fn update(
    names: &[String],
    old: &Records,
    now: u64,
    force: bool,
    lookup: impl FnOnce(Vec<String>) -> BTreeMap<String, BTreeSet<IpAddr>>,
) -> Records {
    let mut result = Records::new();
    let mut todo = vec![];
    for name in names {
        let mut r = old.get(name).cloned().unwrap_or_default();
        if !recent(now, r.updated, STALE) {
            r.addresses.clear();
            r.stale = true
        }
        if force || !recent(now, r.checked, PERIOD) {
            todo.push(name.clone())
        }
        result.insert(name.clone(), r);
    }
    if !todo.is_empty() {
        let mut fresh = lookup(todo.clone());
        for name in todo {
            let r = result.get_mut(&name).unwrap();
            let ips = fresh.remove(&name).unwrap_or_default();
            r.checked = now;
            r.stale = ips.is_empty();
            if !r.stale {
                r.updated = now;
                r.addresses = ips
            } else {
                eprintln!("Не удалось обновить адреса {name}")
            }
        }
    }
    result
}
pub fn refresh(names: &[String], old: &Records, now: u64, force: bool) -> Records {
    update(names, old, now, force, answers)
}
pub fn targets(configured: &BTreeSet<Prefix>, records: &Records) -> BTreeSet<Prefix> {
    let mut set = configured.clone();
    for record in records.values() {
        for &ip in &record.addresses {
            set.insert(Prefix {
                ip,
                len: if ip.is_ipv4() { 32 } else { 128 },
            });
        }
    }
    set
}
fn deadline(records: &Records) -> Option<u64> {
    records
        .values()
        .map(|r| {
            let first = r.checked.saturating_add(PERIOD);
            if r.addresses.is_empty() {
                first
            } else {
                first.min(r.updated.saturating_add(STALE))
            }
        })
        .min()
}
pub fn save(records: &Records) -> io::Result<()> {
    if records.is_empty() {
        unlink(DEADLINE)?;
        return unlink(CACHE);
    }
    let data = records
        .iter()
        .map(|(name, r)| {
            let ips = r
                .addresses
                .iter()
                .map(|a| quote(&a.to_string()))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                r#"{}:{{"checked":{},"updated":{},"stale":{},"addresses":[{}]}}"#,
                quote(name),
                r.checked,
                r.updated,
                r.stale,
                ips
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    store(CACHE, &format!("{{{data}}}"), 0o644)?;
    store(
        DEADLINE,
        &format!("{}\n", deadline(records).ok_or_else(invalid)?),
        0o644,
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_answers() {
        for s in [
            "0.0.0.0",
            "10.0.0.1",
            "100.65.0.1",
            "127.0.0.1",
            "224.0.1.1",
            "192.0.2.3",
            "::1",
            "fc00::1",
            "fe80::2",
            "::ffff:127.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!public(s.parse().unwrap()), "{s}")
        }
        for s in ["8.8.8.8", "9.9.9.9", "2606:4700:4700::1111"] {
            assert!(public(s.parse().unwrap()))
        }
    }
    #[test]
    fn bounded_cache_and_early_removal() {
        let names = ["one.test".to_string(), "two.test".to_string()];
        let first = update(&names, &Records::new(), 10000, false, |todo| {
            todo.into_iter()
                .map(|n| (n, BTreeSet::from(["9.9.9.9".parse().unwrap()])))
                .collect()
        });
        let next = update(&names[..1], &first, 10299, false, |_| panic!());
        assert_eq!(next.len(), 1);
        assert_eq!(deadline(&next), Some(10300));
        let stale = update(&names[..1], &next, 11799, false, |_| BTreeMap::new());
        assert!(stale["one.test"].stale);
        assert_eq!(deadline(&stale), Some(11800));
        let expired = update(&names[..1], &stale, 11800, false, |_| panic!());
        assert!(expired["one.test"].addresses.is_empty());
        assert_eq!(deadline(&expired), Some(12099));
        assert!(valid(&first, 1).is_empty());
        assert!(update(&[], &first, 12000, false, |_| panic!()).is_empty());
    }
}
