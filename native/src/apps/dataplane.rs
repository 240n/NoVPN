//! The egress hook compares the actual NIC with the selected path. An
//! unprocessed role mark (for example after nft table loss) authorizes
//! neither path. No new rule is needed in the host policy routing database.
use super::{
    asm::*,
    btf,
    hooks::{slot, Hooks},
    linux::{self, Hook, Program},
    resolver, split,
};
use crate::{
    assignments::{id, iface},
    invalid,
    nft::Client,
    read,
    rtnl::Netlink,
    support, torrent,
};
use std::{
    fs::File,
    io,
    net::Ipv4Addr,
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::Path,
};

const PROOF: i32 = 0x4a42f001;
pub(super) fn dns(uid: u32) -> Ipv4Addr {
    Ipv4Addr::new(127, 81, (uid >> 8) as u8, uid as u8)
}
pub(super) fn file(uid: u32) -> String {
    // The interface belongs to this boot. The unprivileged user cannot
    // choose it via IPC, and network maintenance needs no write access
    // to the persistent application profiles in /etc.
    format!("/run/novpn/tunnel-{uid}")
}
fn unit(uid: u32) -> String {
    format!("novpn-split-resolver@{uid}.service")
}
fn ifindex(dev: &str) -> io::Result<u32> {
    if !iface(dev) {
        return Err(invalid());
    }
    read(format!("/sys/class/net/{dev}/ifindex"))?
        .parse()
        .map_err(|_| invalid())
}
fn tunnel_device(name: &str) -> bool {
    if !iface(name) || name == "lo" {
        return false;
    }
    let path = Path::new("/sys/class/net").join(name);
    // The test double lives entirely inside the disposable offline guest.
    let fixture = name == "labVpn" && super::lab().unwrap_or(false);
    (fixture || path.join("tun_flags").is_file())
        && !path.join("device").exists()
        && read(path.join("carrier")).is_ok_and(|s| s == "1")
}
/// First activation never trusts an interface supplied over user IPC. Select
/// the kernel's actual route and require a tunnel, then verify both DNS
/// destinations, the alias subnet and the independent physical uplink.
pub(super) fn discover() -> io::Result<String> {
    let candidate = Netlink::open()?.egress(Ipv4Addr::new(1, 1, 1, 1), 0).ok();
    for entry in std::fs::read_dir("/sys/class/net")? {
        let Some(name) = entry?.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if tunnel_device(&name) && candidate.is_some_and(|id| ifindex(&name).ok() == Some(id)) {
            return Ok(name);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotConnected,
        "Ждём активный VPN в режиме TUN.",
    ))
}
fn vpn_index(vpn: &str) -> io::Result<u32> {
    if !tunnel_device(vpn) {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "Интерфейс VPN недоступен.",
        ));
    }
    let tunnel = ifindex(vpn)?;
    let mut nl = Netlink::open()?;
    for dest in [[1, 1, 1, 1], [1, 0, 0, 1], [198, 18, 96, 1]] {
        if nl.egress(dest.into(), 0)? != tunnel {
            return Err(io::Error::other("Не подтверждён интерфейс VPN."));
        }
    }
    Ok(tunnel)
}
fn check(vpn: &str) -> io::Result<(u32, u32, u32, bool)> {
    let (config, _, wan) = torrent::verified_uplink()?;
    let tunnel = vpn_index(vpn)?;
    if tunnel == wan || (0x4a420000..=0x4a42ffff).contains(&config.policy.mark) {
        return Err(invalid());
    }
    Ok((wan, tunnel, config.policy.mark, config.dns_tls))
}
/// R6 holds the skb, R8 holds a verified role tag. The caller has
/// already resolved the full socket once. Share this path with strict.
pub(super) fn verify(c: &mut Code, device: &OwnedFd, downlink: &OwnedFd) {
    c.load(W, 7, 6, 40);
    c.load(W, 9, 6, 8); // skb mark after output and postrouting
    c.eq(9, PROOF, "vpn");
    c.eq(8, split::TAG + split::VPN, "deny");
    c.route(device, 0, 1);
    c.eq(1, 0, "deny");
    c.ner(1, 9, "deny");
    c.eq(0, 0, "deny");
    c.ner(0, 7, "deny");
    c.jump("allow");
    c.label("vpn");
    c.eq(7, 1, "allow"); // loopback is ifindex 1 in the initial netns
    slot(c, downlink);
    c.eq(0, 0, "deny");
    c.load(W, 1, 0, 0);
    c.ner(1, 7, "deny");
    c.jump("allow");
}
fn guard(group: &File, device: &OwnedFd, downlink: &OwnedFd) -> io::Result<Program> {
    let mut c = Code::default();
    c.r(6, 1);
    c.load(DW, 1, 6, 168);
    c.eq(1, 0, "allow");
    c.call(95);
    c.eq(0, 0, "allow");
    c.load(W, 8, 0, 16); // original immutable socket mark
    c.lt(8, split::TAG + split::CLIENT, "allow");
    c.gt(8, split::TAG + split::VPN, "allow");
    verify(&mut c, device, downlink);
    c.label("allow");
    c.ret(1);
    c.label("deny");
    c.ret(0);
    Program::load("nv_split", Hook::Cgroup(group, 8, 1), c)
}
fn dns_zone(uid: u32) -> u64 {
    // Reserve zero for normal traffic, 0x4e54/55 for local NoVPN
    // resolvers, 0x4e56 for adapter DNS and 0x4e57 for game UDP.
    // UIDs 1042–1045 would otherwise overlap the reserved range.
    let id = 1 + (u64::from(uid) + 0x4a41) % (u64::from(u16::MAX) - 4);
    if id >= 0x4e54 {
        id + 4
    } else {
        id
    }
}
fn script(uid: u32, mark: u32, vpn: &str) -> String {
    let zone = dns_zone(uid);
    include_str!("split.nft")
        .replace("@U@", &uid.to_string())
        .replace("@Z@", &zone.to_string())
        .replace("@M@", &format!("{mark:#x}"))
        .replace("@VPN@", vpn)
        .replace("@DNS@", &dns(uid).to_string())
}
// Only counters from this user's authenticated table. The legacy command
// still returns the same three pairs. No endpoint, alias or PID is exported.
const DENIALS: [&str; 25] = [
    "ipv6_dns",
    "ipv6_mdns",
    "ipv6_lan_steam",
    "ipv6_vpn_syn",
    "ipv6_vpn",
    "ipv6_syn",
    "ipv6",
    "alias_use",
    "alias_map",
    "dns_stub",
    "dns_path",
    "direct",
    "game",
    "mdns",
    "llmnr",
    "lan_steam",
    "broadcast",
    "multicast",
    "lan_udp",
    "lan_tcp",
    "lan_other",
    "web",
    "tcp",
    "udp",
    "route",
];
pub(super) fn statistics(uid: u32, details: bool) -> io::Result<String> {
    let table = format!("nv_split_{uid}");
    let raw = Client::default().json(&["list", "counters", "table", "inet", &table])?;
    read_statistics(&raw, &table, details)
}

fn read_statistics(raw: &str, table: &str, details: bool) -> io::Result<String> {
    let doc = crate::json::Document::parse(raw)?;
    let mut counts = [None; 3];
    let mut reasons = [None; DENIALS.len()];
    for row in doc.root().get("nftables").array() {
        let counter = row.get("counter");
        let slot = match counter.get("name").text() {
            Some("refused") => &mut counts[0],
            Some("ssdp_blocked") => &mut counts[1],
            Some("ssdp_vpn") => &mut counts[2],
            Some(name) if details => {
                let Some(key) = name.strip_prefix("deny_") else {
                    continue;
                };
                let Some(index) = DENIALS.iter().position(|&s| s == key) else {
                    continue;
                };
                &mut reasons[index]
            }
            _ => continue,
        };
        if counter.get("family").text() != Some("inet")
            || counter.get("table").text() != Some(table)
            || slot.is_some()
        {
            return Err(invalid());
        }
        *slot = Some([
            counter.get("packets").number().ok_or_else(invalid)?,
            counter.get("bytes").number().ok_or_else(invalid)?,
        ]);
    }
    let [Some(total), Some(blocked), Some(vpn)] = counts else {
        return Err(invalid());
    };
    let data = format!("[{total:?},{blocked:?},{vpn:?}]");
    if !details {
        return Ok(data + "\n");
    }
    // nft reads individual counters in sequence. Do not invent a reason
    // or a negative remainder if the snapshot races a drop or a reset.
    let rows = reason_rows(total, blocked, &reasons).unwrap_or_else(|| "null".to_owned());
    Ok(format!("{{\"counts\":{data},\"reasons\":{rows}}}\n"))
}
fn reason_rows(
    total: [u64; 2],
    mut sum: [u64; 2],
    reasons: &[Option<[u64; 2]>; DENIALS.len()],
) -> Option<String> {
    let mut fields = Vec::new();
    for (name, &pair) in DENIALS.iter().zip(reasons) {
        let [n, bytes] = pair?;
        if n == 0 && bytes == 0 {
            continue;
        }
        if n == 0 || bytes < n {
            return None;
        }
        sum[0] = sum[0].checked_add(n)?;
        sum[1] = sum[1].checked_add(bytes)?;
        fields.push(format!("\"{name}\":[{n},{bytes}]"));
    }
    (sum == total).then(|| format!("{{{}}}", fields.join(",")))
}
fn mappings_match(elements: crate::json::Value<'_>, rows: &[Ipv4Addr]) -> bool {
    let pairs = elements.array();
    if pairs.len() != rows.len() {
        return false;
    }
    let mut expected: std::collections::BTreeMap<_, _> = rows
        .iter()
        .enumerate()
        .map(|(i, ip)| (resolver::address(i), *ip))
        .collect();
    for pair in pairs {
        let mut fields = pair.array();
        let mut field = || fields.next()?.text()?.parse::<Ipv4Addr>().ok();
        let (Some(key), Some(ip)) = (field(), field()) else {
            return false;
        };
        if fields.next().is_some() || expected.remove(&key) != Some(ip) {
            return false;
        }
    }
    expected.is_empty()
}
fn rulebook(uid: u32) -> String {
    format!("/run/novpn/split-policy-{uid}")
}
fn shaped(parsed: crate::json::Value<'_>, rows: &[Ipv4Addr]) -> bool {
    let mut chains = std::collections::BTreeMap::new();
    let mut aliases = false;
    for row in parsed.get("nftables").array() {
        if let Some(chain) = row.get("rule").get("chain").text() {
            *chains.entry(chain).or_insert(0usize) += 1;
        }
        if row.get("map").get("name").text() == Some("aliases") {
            aliases = mappings_match(row.get("map").get("elem"), rows);
        }
    }
    let mut wanted = std::collections::BTreeMap::new();
    let mut name = None;
    for line in include_str!("split.nft").lines().map(str::trim) {
        if let Some(value) = line
            .strip_prefix("chain ")
            .and_then(|s| s.strip_suffix(" {"))
        {
            name = Some(value);
        } else if line == "}" {
            name = None
        } else if let Some(key) = name {
            if !line.is_empty() && !line.starts_with(['#']) && !line.starts_with("type ") {
                *wanted.entry(key).or_insert(0usize) += 1;
            }
        }
    }
    aliases && chains == wanted
}
/// Compare ordered expressions, sets and hooks. Counter totals and
/// dynamic DNS entries change during ordinary traffic and are not policy.
/// The latter are checked separately against the current address journal.
fn same_policy(a: crate::json::Value<'_>, b: crate::json::Value<'_>) -> bool {
    fn fixed(root: crate::json::Value<'_>) -> impl Iterator<Item = crate::json::Value<'_>> {
        root.get("nftables")
            .array()
            .filter(|v| v.has("table") || v.has("chain") || v.has("set") || v.has("rule"))
    }
    let mut installed = fixed(a);
    let mut live = fixed(b);
    let mut seen = false;
    loop {
        match (installed.next(), live.next()) {
            (Some(x), Some(y)) if x.same(y) => seen = true,
            (None, None) => return seen,
            _ => return false,
        }
    }
}
fn valid_table(
    uid: u32,
    rows: &[Ipv4Addr],
    script: &str,
    net: &Client,
    cmd: &[&str],
) -> io::Result<bool> {
    let source = read(rulebook(uid))?;
    let Some(listing) = source.strip_prefix(script) else {
        return Ok(false);
    };
    let expected = crate::json::Document::parse(listing)?;
    let doc = crate::json::Document::parse(&net.json(cmd)?)?;
    Ok(shaped(doc.root(), rows) && same_policy(expected.root(), doc.root()))
}
fn reconcile(uid: u32, mark: u32, vpn: &str) -> io::Result<()> {
    let _lock = resolver::lock_aliases(uid)?;
    let rows = resolver::history(uid)?;
    let rules = script(uid, mark, vpn);
    let table = format!("nv_split_{uid}");
    let cmd = ["list", "table", "inet", &table];
    let net = Client::default();
    if valid_table(uid, &rows, &rules, &net, &cmd).unwrap_or(false) {
        return Ok(());
    }
    let elements = resolver::restore(uid, &rows);
    // First acquisition is exclusive, including the race between discovery
    // and commit. Only a table we already own may be rebuilt on an event.
    let begin = if Path::new(&rulebook(uid)).is_file() {
        "destroy"
    } else {
        "create"
    };
    net.send(&format!("{begin} table inet {table}\n{rules}\n{elements}"))?;
    // Only a successful privileged install can establish the reference.
    // Match the exact policy text as well, including the VPN and route mark.
    let saved = (|| {
        let listing = net.json(&cmd)?;
        let doc = crate::json::Document::parse(&listing)?;
        if !shaped(doc.root(), &rows) {
            return Err(invalid());
        }
        support::atomic(rulebook(uid), &format!("{rules}{listing}"), 0o600)
    })();
    if saved.is_err() {
        let _ = remove(uid);
    }
    saved
}
/// Called by the existing netlink observer on changes only. A disconnected
/// VPN never authorizes a replacement interface or a physical fallback.
pub(super) fn changed(uid: u32, dir: &Path, online: bool) -> io::Result<()> {
    if !dir.join("guard").exists() {
        return Ok(());
    }
    let vpn = read(file(uid))?;
    let guard = linux::get(&dir.join("guard"))?;
    let mut tunnel = 0u32;
    if online && iface(&vpn) {
        if let Ok(next) = vpn_index(&vpn) {
            if let Some(policy) = crate::config::Policy::saved()? {
                reconcile(uid, policy.mark, &vpn)?;
                tunnel = next;
            }
        }
    }
    if linux::lookup::<4>(&guard, &0u32.to_ne_bytes())? != tunnel.to_ne_bytes() {
        linux::update(&guard, &0u32.to_ne_bytes(), &tunnel.to_ne_bytes())?;
    }
    Ok(())
}
fn has_table(uid: u32) -> bool {
    Client::default()
        .json(&["list", "table", "inet", &format!("nv_split_{uid}")])
        .is_ok()
}
pub(super) fn prepare(uid: u32, dir: &Path, vpn: &str) -> io::Result<()> {
    let (wan, tunnel, mark, secure) = check(vpn)?;
    let device = linux::get(&dir.join("device"))?;
    if linux::lookup::<8>(&device, &0u32.to_ne_bytes())? != super::route(wan, mark, secure) {
        return Err(invalid());
    }
    if dir.join("guard").exists() {
        if !dir.join("nv_split").exists() && !dir.join("nv_egress").exists() {
            return Err(invalid());
        }
        if read(file(uid))? != vpn {
            return Err(io::Error::other(
                "Сначала завершите текущую сетевую сессию.",
            ));
        }
        reconcile(uid, mark, vpn)?;
        linux::update(
            &linux::get(&dir.join("guard"))?,
            &0u32.to_ne_bytes(),
            &tunnel.to_ne_bytes(),
        )?;
        return Ok(());
    }
    let group = File::open(super::group(uid))?;
    let group_id = group.metadata()?.ino();
    if linux::lookup::<8>(&linux::get(&dir.join("group"))?, &0u32.to_ne_bytes())?
        != group_id.to_ne_bytes()
    {
        return Err(invalid());
    }
    let guard_map = linux::get(&dir.join("tunnel"))?;
    linux::update(&guard_map, &0u32.to_ne_bytes(), &tunnel.to_ne_bytes())?;
    let guard = (!dir.join("nv_egress").exists())
        .then(|| guard(&group, &device, &guard_map))
        .transpose()?;
    let ipc = if dir.join("nv_unix_stream").exists() {
        None
    } else {
        Some(
            Hooks {
                tunnel: &guard_map,
                btf: &btf::Kernel::running()?,
                group: &group,
                group_id,
                user: uid,
                tasks: &linux::get(&dir.join("tasks"))?,
                rules: &linux::get(&dir.join("index"))?,
                device: &device,
                sockets: &linux::get(&dir.join("sockets"))?,
                steam: &linux::get(&dir.join("steam"))?,
                measure: false,
            }
            .client_dns()?,
        )
    };
    if has_table(uid) {
        return Err(io::Error::other("Таблица разделения уже существует."));
    }
    support::store(&file(uid), &format!("{vpn}\n"), 0o600)?;
    if let Err(e) = reconcile(uid, mark, vpn) {
        support::unlink(file(uid))?;
        return Err(e);
    }
    let result = (|| {
        linux::pin(&guard_map, &dir.join("guard"))?;
        for p in guard.into_iter().chain(ipc) {
            linux::pin(&p.link()?, &dir.join(p.name))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = remove(uid);
        let _ = support::unlink(file(uid));
        for name in ["guard", "nv_split", "nv_split_ipc"] {
            let _ = support::unlink(dir.join(name));
        }
    }
    result
}
pub(super) fn initialized(dir: &Path) -> io::Result<bool> {
    let fd = linux::get(&dir.join("tunnel"))?;
    Ok(linux::lookup::<4>(&fd, &1u32.to_ne_bytes())? == 1u32.to_ne_bytes())
}
/// Report the last network event, without probing or reloading on UI reads.
pub(super) fn complete(dir: &Path) -> io::Result<bool> {
    let tunnel = linux::get(&dir.join("tunnel"))?;
    let device = linux::get(&dir.join("device"))?;
    let idx = linux::lookup::<4>(&tunnel, &0u32.to_ne_bytes())?;
    let route = linux::lookup::<8>(&device, &0u32.to_ne_bytes())?;
    Ok(idx != [0; 4] && route[..4] != [0; 4] && route[4..] != [0; 4])
}
pub(super) fn ready(uid: u32, dir: &Path) -> io::Result<()> {
    let first = !dir.join("guard").exists();
    let result = activate(uid, dir);
    if first && result.is_err() {
        cancel_first(dir)?;
    }
    result
}
/// Never drop an old client's guards when an editor transaction fails.
/// The caller holds the per-user lock and knows this was a first attempt.
pub(super) fn cancel_first(dir: &Path) -> io::Result<()> {
    let map = linux::get(&dir.join("tunnel"))?;
    for slot in 0u32..2 {
        linux::update(&map, &slot.to_ne_bytes(), &0u32.to_ne_bytes())?;
    }
    if dir.join("guard").exists() {
        cleanup(dir)?;
        for name in ["nv_split", "nv_split_ipc", "guard"] {
            support::unlink(dir.join(name))?;
        }
    }
    Ok(())
}
fn activate(uid: u32, dir: &Path) -> io::Result<()> {
    let mut vpn = read(file(uid))?;
    if vpn.is_empty() {
        vpn = discover()?;
    }
    prepare(uid, dir, &vpn)?;
    if !dir.join("nv_split_ipc").exists() && !dir.join("nv_unix_stream").exists() {
        return Err(invalid());
    }
    support::require(&["start", &unit(uid)])?;
    let fd = linux::get(&dir.join("tunnel"))?;
    linux::update(&fd, &1u32.to_ne_bytes(), &1u32.to_ne_bytes())
}
fn remove(uid: u32) -> io::Result<()> {
    Client::default().send(&format!("destroy table inet nv_split_{uid}\n"))?;
    support::unlink(rulebook(uid))
}
pub(super) fn cleanup(dir: &Path) -> io::Result<()> {
    if dir.join("guard").exists() {
        let uid = dir
            .file_name()
            .and_then(|v| v.to_str())
            .and_then(|s| s.strip_prefix("novpn_apps_"))
            .and_then(id)
            .ok_or_else(invalid)?;
        support::require(&["stop", &unit(uid)])?;
        remove(uid)?;
        support::unlink(file(uid))?;
        support::unlink(resolver::readiness(uid))?;
        // Keep the address journal through same-boot session recreation.
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn split_zones_never_overlap_system_or_direct_udp() {
        let mut used = std::collections::BTreeSet::new();
        for id in 0..(u32::from(u16::MAX) - 4) {
            let zone = dns_zone(id);
            assert!((1..=65535).contains(&zone) && !(0x4e54..=0x4e57).contains(&zone));
            assert!(used.insert(zone));
        }
        assert_eq!(dns_zone(1000), 0x4a42 + 1000);
        assert_ne!(dns_zone(u32::MAX), 0);
    }
    #[test]
    fn statistics_only_for_authenticated_table() {
        let rows = r#"{"nftables":[
            {"counter":{"name":"ssdp_vpn","packets":24,"bytes":4704,"family":"inet","table":"nv_split_1000"}},
            {"counter":{"name":"ssdp_blocked","packets":18,"bytes":3528,"family":"inet","table":"nv_split_1000"}},
            {"counter":{"name":"refused","packets":22,"bytes":4312,"family":"inet","table":"nv_split_1000"}},
            {"counter":{"name":"different","packets":12,"bytes":72}}
        ]}"#;
        let read = |s: &str| read_statistics(s, "nv_split_1000", false);
        assert_eq!(read(rows).unwrap(), "[[22, 4312],[18, 3528],[24, 4704]]\n");
        let detailed = |s: &str| read_statistics(s, "nv_split_1000", true);
        assert!(detailed(rows).unwrap().ends_with("\"reasons\":null}\n"));
        let known = rows.replace("different", "deny_mdns");
        assert!(detailed(&known).is_err());
        let present = known.replace(
            "\"bytes\":72",
            r#""bytes":72,"family":"inet","table":"nv_split_1000""#,
        );
        assert!(detailed(&present).unwrap().ends_with("\"reasons\":null}\n"));
        assert!(detailed(&present.replace("\"ssdp_vpn\"", "\"deny_mdns\"")).is_err());
        assert_eq!(read(&known).unwrap(), read(rows).unwrap());
        for bad in [
            rows.replacen("nv_split_1000", "nv_split_1001", 1),
            rows.replacen("inet", "ip", 1),
            rows.replace("ssdp_blocked", "refused"),
            rows.replace("ssdp_blocked", "missing"),
            rows.replace("3528", "-1"),
            rows.replace("4704", "null"),
            rows.replace("22,", "\"22\","),
        ] {
            assert!(read(&bad).is_err());
        }
    }
    #[test]
    fn only_complete_matching_reason_snapshots_are_exposed() {
        let mut rows = [Some([0, 0]); DENIALS.len()];
        assert_eq!(reason_rows([1, 60], [1, 60], &rows).as_deref(), Some("{}"));
        rows[0] = Some([2, 180]);
        assert_eq!(
            reason_rows([3, 240], [1, 60], &rows).as_deref(),
            Some(r#"{"ipv6_dns":[2,180]}"#)
        );
        assert!(reason_rows([3, 239], [1, 60], &rows).is_none());
        assert!(reason_rows([4, 240], [1, 60], &rows).is_none());
        assert!(reason_rows([1, 2], [u64::MAX, u64::MAX], &rows).is_none());
        rows[1] = None;
        assert!(reason_rows([3, 240], [1, 60], &rows).is_none());
        rows[1] = Some([0, 1]);
        assert!(reason_rows([3, 241], [1, 60], &rows).is_none());
    }
    #[test]
    fn every_drop_has_exactly_one_reason_and_one_total() {
        let policy = include_str!("split.nft");
        for name in DENIALS {
            assert_eq!(
                policy.matches(&format!("counter deny_{name} {{}}")).count(),
                1
            );
            assert!(policy.contains(&format!(
                "counter name deny_{name} counter name refused drop"
            )));
        }
        for rule in policy.lines().filter(|s| s.ends_with(" drop")) {
            assert!(rule.ends_with("counter name refused drop"));
            assert_eq!(rule.matches("counter name ").count(), 2);
            let name = rule
                .split_once("counter name ")
                .unwrap()
                .1
                .split_whitespace()
                .next()
                .unwrap();
            assert!(
                name == "ssdp_blocked"
                    || name
                        .strip_prefix("deny_")
                        .is_some_and(|x| DENIALS.contains(&x))
            );
        }
    }
    #[test]
    fn policy_contents_and_order_are_significant() {
        let baseline = r#"{"nftables":[{"counter":{"packets":1}},{"chain":{"name":"choose","prio":-155}},{"rule":{"expr":[{"drop":null}]}},{"rule":{"expr":[{"return":null}]}}]}"#;
        let expected = crate::json::Document::parse(baseline).unwrap();
        let same = |other: &str| {
            same_policy(
                expected.root(),
                crate::json::Document::parse(other).unwrap().root(),
            )
        };
        assert!(same(&baseline.replace("packets\":1", "packets\":5")));
        assert!(!same(&baseline.replace("-155", "-154")));
        assert!(!same(&baseline.replace("drop", "return")));
        assert!(!same(
            &baseline
                .replace("return", "__swap")
                .replace("drop", "return")
                .replace("__swap", "drop")
        ));
        assert!(!same(r#"{"nftables":[]}"#));
    }
    #[test]
    fn exact_aliases_independent_of_order() {
        let rows = [Ipv4Addr::new(8, 8, 4, 4), Ipv4Addr::new(9, 9, 9, 9)];
        let valid = r#"[["198.18.96.2","9.9.9.9"],["198.18.96.1","8.8.4.4"]]"#;
        let check =
            |data: &str| mappings_match(crate::json::Document::parse(data).unwrap().root(), &rows);
        assert!(check(valid));
        for other in [
            valid.replace("9.9.9.9", "9.9.9.8"),
            valid.replace("96.2", "96.1"),
            valid.replace("96.2", "96.3"),
            valid.replace("8.8.4.4", "127.0.0.1"),
            "[]".into(),
        ] {
            assert!(!check(&other));
        }
    }
}
