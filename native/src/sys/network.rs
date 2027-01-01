//! One-shot network transactions. The listener only schedules them. Never
//! re-read the routes on a watchdog pulse or an unchanged domain refresh.
use crate::{
    assignments::{id, iface},
    config::{self, Config, Policy, CONF, DNS, POLICY, RUN, UPLINK},
    domains, filter, invalid,
    nft::Client,
    policy::{self, Routes},
    read,
    rtnl::Netlink,
    session,
    support::{atomic, ctl, ensure_run, lock, require, root, unlink},
};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
const DNS_RUNTIME: &str = "/run/novpn/dns.conf";
const DNS_SERVICE: &str = "novpn-dns.service";
pub(crate) const LOCK: &str = "/run/novpn/network.lock";
const CREATED: &str = "/run/novpn/nft.created";
fn bind_dns(template: &str, dev: &str) -> io::Result<String> {
    if !config::physical(dev) {
        return Err(invalid());
    }
    let mut output = String::new();
    for line in template.split_inclusive('\n') {
        let value = line.trim_start();
        let mut replacement = None;
        for start in ["server=1.1.1.1@", "server=1.0.0.1@"] {
            let Some(rest) = value.strip_prefix(start) else {
                continue;
            };
            let name = rest
                .split(|c: char| c.is_whitespace() || c == '#')
                .next()
                .unwrap();
            let after = &rest[name.len()..];
            if iface(name) && (after.trim().is_empty() || after.trim_start().starts_with('#')) {
                replacement = Some(format!("{}{dev}{after}", &line[..line.len() - rest.len()]));
            }
        }
        output.push_str(replacement.as_deref().unwrap_or(line));
    }
    Ok(output)
}
fn verify_dns(text: &str) -> io::Result<()> {
    let mut child = Command::new("/usr/bin/dnsmasq")
        .args(["--test", "--conf-file=-"])
        .stdin(Stdio::piped())
        .spawn()?;
    let result = child.stdin.take().unwrap().write_all(text.as_bytes());
    let status = child.wait()?;
    result?;
    if !status.success() {
        return Err(io::Error::other("Проверьте конфигурацию dnsmasq."));
    }
    Ok(())
}
fn repair_dns(
    client: &Client,
    restart: bool,
    secure: bool,
    adapter: Option<&str>,
    happ: bool,
) -> io::Result<()> {
    if ctl(&["is-active", "--quiet", DNS_SERVICE])? {
        if restart || !filter::dns_ready(client, secure, adapter, happ) {
            let _switch = lock(crate::dns::SWITCH, true)?;
            require(&["restart", DNS_SERVICE])?
        }
    } else if secure || ctl(&["is-failed", "--quiet", DNS_SERVICE])? {
        require(&["start", DNS_SERVICE])?
    }
    Ok(())
}
fn cleanup(client: &Client, p: &Policy) -> io::Result<()> {
    crate::apps::network(false)?;
    // Use a fresh socket for cleanup even after a truncated earlier dump.
    let mut nl = Netlink::open()?;
    session::cleanup()?;
    policy::reconcile_rules(&mut nl, p, None)?;
    Routes::snapshot(&mut nl, p, true)?.reconcile(&mut nl, p, None)?;
    if Path::new(CREATED).exists() {
        client.send(
            "destroy table ip novpn_dns\ndestroy table inet novpn_dns\ndestroy table inet novpn_dot\ndestroy table inet novpn\n",
        )?
    }
    for path in [
        UPLINK,
        DNS_RUNTIME,
        crate::dns_tunnels::PATH,
        crate::torrent::PRIVATE_FILE,
        crate::torrent::SYSTEM_FILE,
        "/run/novpn/domains.json",
        "/run/novpn/domains.next",
        "/run/novpn/network-event",
        crate::dns::SWITCH,
        CREATED,
        POLICY,
    ] {
        unlink(path)?
    }
    Ok(())
}
fn apply(cfg: &Config, action: &str) -> io::Result<()> {
    let saved = Policy::saved()?;
    if saved.as_ref().is_some_and(|p| p != &cfg.policy) {
        return Err(io::Error::other(
            "Изменились MARK, TABLE или PRIO. Перезапустите novpn-route.service.",
        ));
    }
    let old = read(UPLINK)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs();
    let cache = domains::load(&cfg.names)?;
    let client = Client::default();
    if action == "domains" {
        if saved.is_none() || !config::physical(&old) {
            return Err(io::Error::other("Маршрутизация NoVPN не запущена."));
        }
        let fresh = domains::refresh(&cfg.names, &cache, now, false);
        let targets = domains::targets(&cfg.networks, &fresh);
        if domains::targets(&cfg.networks, &cache) != targets {
            filter::reconcile(&client, cfg, &old, false, &targets)?;
            policy::reconcile_rules(&mut Netlink::open()?, &cfg.policy, Some(&targets))?;
        }
        return domains::save(&fresh);
    }
    let mut nl = Netlink::open()?;
    let routes = Routes::snapshot(&mut nl, &cfg.policy, false)?;
    let previous = if config::physical(&old) {
        &old
    } else {
        &cfg.iface
    };
    let dev = if cfg.auto {
        routes
            .choose(None, previous)
            .unwrap_or_else(|_| previous.clone())
    } else {
        cfg.iface.clone()
    };
    let starting = action == "start";
    let changed = dev != old;
    let adapter = cfg.dns_policy.adapter.then_some(dev.as_str());
    let happ = cfg.dns_policy.happ;
    if adapter.is_some()
        && Path::new("/sys/class/net").join(&dev).exists()
        && !Path::new("/sys/class/net")
            .join(&dev)
            .join("device")
            .exists()
    {
        return Err(io::Error::other(
            "Для шифрования DNS выберите физический адаптер.",
        ));
    }
    // Only the opt-in split resolver needs userspace tunnel ownership.
    // Link changes update its sets in place, never restart an app or VPN.
    let tunnels = if happ {
        // A disappearing device can invalidate a netlink dump mid-flight.
        // Retry once on a fresh socket. Keep both fences in place on error.
        crate::tunnel_owners::inspect(&mut nl)
            .or_else(|_| crate::tunnel_owners::inspect(&mut Netlink::open()?))
            .map_err(|e| eprintln!("Не удалось проверить туннели DNS ({:?}).", e.kind()))
            .ok()
    } else {
        None
    };
    let dns = if cfg.dns_tls {
        crate::dns::template(cfg, &dev)
    } else {
        bind_dns(&fs::read_to_string(DNS)?, &dev)?
    };
    let dns_changed = read(DNS_RUNTIME)? != dns.trim();
    if dns_changed {
        verify_dns(&dns)?
    }
    if saved.is_none() {
        if !starting {
            return Err(io::Error::other(
                "Не найдено состояние маршрутизации NoVPN.",
            ));
        }
        atomic(POLICY, &cfg.policy_json(), 0o644)?;
    }
    let result = (|| {
        if happ {
            crate::tunnel_owners::publish(tunnels.as_deref())?;
        }
        // Block plain requests independently of the redirect before any
        // change of routes, process or listener. A dead stub must stay closed.
        let rebuild_fence =
            cfg.dns_tls && (starting || dns_changed || !filter::protected(&client, adapter, happ));
        if rebuild_fence {
            client.send(&crate::dns::lockdown(&cfg.mark_text, adapter, happ))?;
        }
        if cfg.dns_tls {
            crate::support::store(
                crate::torrent::PRIVATE_FILE,
                crate::dns_mode::PRIVATE,
                0o644,
            )?;
            crate::support::store(
                crate::torrent::SYSTEM_FILE,
                crate::torrent::SYSTEM_RESOLV,
                0o644,
            )?;
        }
        let mut records = domains::valid(&cache, now);
        let targets = domains::targets(&cfg.networks, &records);
        routes.reconcile(&mut nl, &cfg.policy, Some(&dev))?;
        filter::reconcile(&client, cfg, &dev, starting, &targets)?;
        policy::reconcile_rules(&mut nl, &cfg.policy, Some(&targets))?;
        if changed {
            atomic(UPLINK, &format!("{dev}\n"), 0o644)?;
            println!("Интерфейс NoVPN: {old} → {dev}")
        }
        // A damaged strict profile must not prevent DNS repair for everyone.
        let app_routes = crate::apps::network(true);
        if dns_changed {
            atomic(DNS_RUNTIME, &dns, 0o644)?
        }
        if !starting {
            // A new split fence needs the current resolver's dynamic UID.
            repair_dns(
                &client,
                changed || dns_changed || (happ && rebuild_fence),
                cfg.dns_tls,
                adapter,
                happ,
            )?;
            if cfg.dns_tls
                && (!filter::dns_ready(&client, true, adapter, happ)
                    || !filter::protected(&client, adapter, happ))
            {
                return Err(io::Error::other("Правила защищённого DNS не подтверждены."));
            }
            if happ {
                crate::dns::sync_tunnels(&client, tunnels.as_deref().unwrap_or_default())?;
            }
            // Restore connectivity first so queries need not wait for an old link.
            let fresh = domains::refresh(&cfg.names, &cache, now, changed || action == "force");
            let next = domains::targets(&cfg.networks, &fresh);
            if next != targets {
                filter::reconcile(&client, cfg, &dev, false, &next)?;
                policy::reconcile_rules(&mut nl, &cfg.policy, Some(&next))?;
            }
            records = fresh;
        }
        if !cfg.dns_tls && (starting || dns_changed || action == "force") {
            client.send("destroy table inet novpn_dot\n")?;
        }
        if !happ {
            unlink(crate::dns_tunnels::PATH)?;
        }
        domains::save(&records)?;
        app_routes
    })();
    if result.is_err() && starting && saved.is_none() {
        if let Err(e) = cleanup(&client, &cfg.policy) {
            eprintln!("Ошибка отката NoVPN: {e}")
        }
    }
    result
}
fn rewrite(
    text: &str,
    auto: &str,
    selected: &str,
    names: &str,
    secure: bool,
    adapter: bool,
    split: Option<(bool, &str)>,
) -> io::Result<String> {
    let mut output = text.to_string();
    let mut updates = vec![
        ("AUTO_IFACE", auto.to_string()),
        ("DNS_TLS", u8::from(secure).to_string()),
        ("ADAPTER_DNS_TLS", u8::from(adapter).to_string()),
        ("IFACE", selected.to_string()),
        (
            "VIA_VPN_DOMAINS",
            format!("\"{}\"", config::domains(names)?.join(" ")),
        ),
    ];
    if let Some((enabled, list)) = split {
        if enabled && !adapter {
            return Err(invalid());
        }
        let names = crate::happ_rules::normalize(list)?;
        updates.push(("HAPP_DNS", u8::from(enabled).to_string()));
        updates.push(("HAPP_DIRECT_DNS", format!("\"{names}\"")));
    }
    for (field, val) in updates {
        let key = format!("NOVPN_{field}=");
        let assignment = format!("{key}{val}\n");
        let mut next = String::new();
        let mut found = false;
        for line in output.split_inclusive('\n') {
            let trimmed = line.trim_start();
            let plain = trimmed
                .strip_prefix("export")
                .filter(|s| s.starts_with([' ', '\t']))
                .map_or(trimmed, str::trim_start);
            if plain.starts_with(&key) {
                found = true;
                next.push_str(&assignment)
            } else {
                next.push_str(line)
            }
        }
        if !found {
            if !next.ends_with('\n') {
                next.push('\n')
            }
            next.push_str(&assignment)
        }
        output = next;
    }
    Ok(output)
}
fn configure(
    auto: &str,
    device: &str,
    names: &str,
    secure: Option<bool>,
    adapter: Option<bool>,
    split: Option<(bool, &str)>,
) -> io::Result<()> {
    if !matches!(auto, "0" | "1") {
        return Err(invalid());
    }
    let _guard = lock("/run/novpn-install.lock", false)?;
    let meta = fs::symlink_metadata(CONF)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(io::Error::other(
            "Проверьте владельца и права /etc/novpn.conf.",
        ));
    }
    let old = fs::read_to_string(CONF)?;
    let config = Config::parse(&old)?;
    let selected = Routes::snapshot(&mut Netlink::open()?, &config.policy, false)?
        .choose((auto == "0").then_some(device), &read(UPLINK)?)?;
    let secure = secure.unwrap_or(config.dns_policy.apps);
    let adapter = adapter.unwrap_or(config.dns_policy.adapter);
    if (secure || adapter) && !Path::new("/usr/bin/bwrap").is_file() {
        return Err(io::Error::other(
            "Установите bubblewrap для отдельного DNS.",
        ));
    }
    let new = rewrite(&old, auto, &selected, names, secure, adapter, split)?;
    let next = Config::parse(&new)?;
    require(&["is-active", "--quiet", "novpn-route.service"])?;
    // A validated, explicit change gets a new attempt and room for rollback.
    // Never reset the service rate limit from the watcher or a restart loop.
    if next.dns_policy != config.dns_policy
        || next.happ_direct != config.happ_direct
        || (next.dns_policy.happ && next.names != config.names)
        || (next.dns_tls && next.iface != config.iface)
    {
        require(&["reset-failed", DNS_SERVICE])?;
    }
    atomic("/etc/novpn.conf.previous", &old, 0o600)?;
    atomic(CONF, &new, meta.mode() & 0o777)?;
    if let Err(e) = apply(&next, "force") {
        atomic(CONF, &old, meta.mode() & 0o777)?;
        apply(&config, "force")?;
        return Err(e);
    }
    Ok(())
}
fn status() -> io::Result<()> {
    let cfg = Config::load()?;
    let p = cfg.policy.priority;
    for family in policy::families() {
        let flag = if family == crate::rtnl::V4 {
            "-4"
        } else {
            "-6"
        };
        println!("== ip {flag} rules");
        let rules = Command::new("/usr/bin/ip")
            .args([flag, "rule", "show"])
            .output()?;
        for line in String::from_utf8_lossy(&rules.stdout).lines() {
            if line
                .split_once(':')
                .and_then(|(number, _)| id(number))
                .is_some_and(|n| (p - 1..=p + 2).contains(&n))
            {
                println!("{line}")
            }
        }
        println!("== ip {flag} table {}", cfg.policy.table);
        Command::new("/usr/bin/ip")
            .args([
                flag,
                "route",
                "show",
                "table",
                &cfg.policy.table.to_string(),
            ])
            .status()?;
    }
    session::status();
    println!("== nft table inet novpn");
    // Do not disclose live TCP peer addresses in a diagnostic report.
    Command::new("/usr/bin/nft")
        .args(["-t", "list", "table", "inet", "novpn"])
        .status()?;
    for name in ["uplink", "via4", "via6"] {
        Command::new("/usr/bin/nft")
            .args(["list", "set", "inet", "novpn", name])
            .status()?;
    }
    Ok(())
}
fn happ_input() -> io::Result<String> {
    let mut raw = String::new();
    io::stdin()
        .take(crate::happ_rules::MAX_BYTES as u64 + 1)
        .read_to_string(&mut raw)?;
    crate::happ_rules::normalize(&raw)
}
// A waiting worker cannot defer its deadline. After the lock is acquired,
// ask systemd once for the remaining budget (12 + 38 <= 50 s). No idle timer.
fn locked_budget(address: &std::ffi::OsStr) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let dest = match address.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(address)?,
    };
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    socket.send_to_addr(b"EXTEND_TIMEOUT_USEC=38000000", &dest)?;
    Ok(())
}
pub fn run(args: &[&str]) -> io::Result<()> {
    if let ["status"] = args {
        return status();
    }
    ensure_run()?;
    let _lock = lock(LOCK, true)?;
    if matches!(args, ["sync" | "domains"]) {
        if let Some(addr) = std::env::var_os("NOTIFY_SOCKET") {
            // Older managers without this notification still have their timeout.
            if let Err(e) = locked_budget(&addr) {
                eprintln!("Не удалось продлить время обработки сети ({:?}).", e.kind());
            }
        }
    }
    match args {
        ["stop"] => {
            let p = match Policy::saved()? {
                Some(p) => p,
                None => Config::load()?.policy,
            };
            cleanup(&Client::default(), &p)
        }
        ["configure", "--auto", auto, "--iface", dev, "--domains", names] => {
            configure(auto, dev, names, None, None, None)
        }
        ["configure", "--auto", auto, "--iface", dev, "--domains", names, "--dns-tls", value @ ("0" | "1")] => {
            configure(auto, dev, names, Some(*value == "1"), None, None)
        }
        ["configure", "--auto", auto, "--iface", dev, "--domains", names, "--adapter-dns-tls", adapter @ ("0" | "1")] => {
            configure(auto, dev, names, None, Some(*adapter == "1"), None)
        }
        ["configure", "--auto", auto, "--iface", dev, "--domains", names, "--dns-tls", value @ ("0" | "1"), "--adapter-dns-tls", adapter @ ("0" | "1")] => {
            configure(
                auto,
                dev,
                names,
                Some(*value == "1"),
                Some(*adapter == "1"),
                None,
            )
        }
        ["configure", "--auto", auto, "--iface", dev, "--domains", names, "--dns-tls", "0", "--adapter-dns-tls", adapter @ ("0" | "1"), "--happ-dns", happ @ ("0" | "1"), "--happ-rules-stdin"] =>
        {
            let rules = happ_input()?;
            configure(
                auto,
                dev,
                names,
                Some(false),
                Some(*adapter == "1"),
                Some((*happ == "1", &rules)),
            )
        }
        ["mark-on" | "restore-user", uid] => session::attach(
            &Client::default(),
            &Config::load()?,
            id(uid).ok_or_else(invalid)?,
            args[0] == "restore-user",
        ),
        ["mark-off", uid] => session::detach(&Client::default(), id(uid).ok_or_else(invalid)?),
        ["start" | "sync" | "force" | "domains"] => apply(&Config::load()?, args[0]),
        ["sync-gw"] => apply(&Config::load()?, "sync"),
        _ => Err(invalid()),
    }
}

pub fn dispatcher(args: &[&str]) -> io::Result<()> {
    root()?;
    if !matches!(
        args.get(1),
        Some(
            &("up"
                | "down"
                | "dhcp4-change"
                | "dhcp6-change"
                | "reapply"
                | "vpn-up"
                | "vpn-down"
                | "connectivity-change"
                | "dns-change"
                | "resume")
        )
    ) {
        return Ok(());
    }
    if !ctl(&["is-active", "--quiet", "novpn-route.service"])? {
        return Ok(());
    }
    if ctl(&["is-active", "--quiet", "novpn-network.service"])?
        && fs::OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(crate::open_flags::NOFOLLOW)
            .open(format!("{RUN}/network-event"))
            .is_ok()
    {
        return Ok(());
    }
    require(&["--no-block", "start", "novpn-maintain.service"])
}
use std::os::unix::fs::OpenOptionsExt;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn happ_settings_are_atomic_and_legacy_calls_preserve_them() {
        let a = rewrite(
            "NOVPN_IFACE=eth0",
            "1",
            "eth0",
            "",
            false,
            true,
            Some((true, "Vk.RU full:a.xx")),
        )
        .unwrap();
        let b = rewrite(&a, "0", "en2", "some.site", false, true, None).unwrap();
        let c = Config::parse(&b).unwrap();
        assert!(c.dns_policy.happ && c.dns_policy.adapter);
        assert_eq!(c.happ_direct, "full:a.xx vk.ru");
        assert!(rewrite(&b, "1", "eth0", "", false, false, Some((true, "vk.ru"))).is_err());
        assert!(rewrite(
            &b,
            "1",
            "eth0",
            "",
            false,
            true,
            Some((true, "example.org\nNOVPN_MARK=1"))
        )
        .is_err());
        let off = rewrite(&b, "0", "en2", "", false, true, Some((false, "vk.ru"))).unwrap();
        let c = Config::parse(&off).unwrap();
        assert!(!c.dns_policy.happ && c.dns_policy.adapter);
    }
    #[test]
    fn dns_rewrite_preserves_custom_servers() {
        let data="  server=1.1.1.1@eth0   # text\nserver=9.9.9.9@eth0\nserver=/zone/1.0.0.1@eth0\nserver=1.0.0.1@eth0";
        assert_eq!(
            bind_dns(data, "wifi").unwrap(),
            data.replace("1.1.1.1@eth0", "1.1.1.1@wifi")
                .replace("server=1.0.0.1@eth0", "server=1.0.0.1@wifi")
        );
    }
    #[test]
    fn preserve_config_comments_and_options() {
        let data = "# custom\nNOVPN_IFACE=eth0\nNOVPN_MARK=0x9\nexport NOVPN_AUTO_IFACE=1\n";
        let out = rewrite(data, "0", "en2", "Example.ORG.", false, false, None).unwrap();
        assert!(out.contains("# custom\n") && out.contains("NOVPN_MARK=0x9\n"));
        let c = Config::parse(&out).unwrap();
        assert!(!c.auto);
        assert_eq!(c.iface, "en2");
        assert_eq!(c.names, ["example.org"]);
        let secure = rewrite(&out, "1", "eth0", "", true, false, None).unwrap();
        assert!(Config::parse(&secure).unwrap().dns_tls);
        assert_eq!(secure.matches("NOVPN_DNS_TLS=").count(), 1);
        let disabled = rewrite(&secure, "1", "eth0", "", false, false, None).unwrap();
        assert!(!Config::parse(&disabled).unwrap().dns_tls);
        let all = rewrite(&disabled, "1", "eth0", "", false, true, None).unwrap();
        let parsed = Config::parse(&all).unwrap();
        assert!(parsed.dns_tls && parsed.dns_policy.adapter && !parsed.dns_policy.apps);
        assert_eq!(all.matches("NOVPN_ADAPTER_DNS_TLS=").count(), 1);
        assert_eq!(
            rewrite(&all, "1", "eth0", "", false, false, None).unwrap(),
            disabled
        );
    }
}
