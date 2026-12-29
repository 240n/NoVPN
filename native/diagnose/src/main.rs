//! Run only at the user's request. The desktop and the CLI both enter
//! the installed launcher before any DNS or service request is allowed.
#[path = "../../src/assignments.rs"]
mod assignments;
#[path = "../../src/cloudflare.rs"]
mod cloudflare;
mod directory;
mod dns;
#[path = "../../src/dns_policy.rs"]
mod dns_policy;
#[path = "../../src/dns_tunnels.rs"]
mod dns_tunnels;
// Share the existing, validated kernel dump code. This unprivileged
// process only calls open() and dump(RTM_GETLINK).
#[allow(dead_code)]
#[path = "../../src/sys/rtnl.rs"]
mod rtnl;
fn invalid() -> std::io::Error {
    std::io::ErrorKind::InvalidData.into()
}
mod dot;
mod downloads;
mod happ_import;
#[path = "../../src/happ_rules.rs"]
mod happ_rules;
mod measure;
mod onward;
mod plan;
mod report;
mod split;
mod transport;

use plan::Profile;
use report::{Check, Failure, Mode, ResultRow};
use std::os::unix::process::CommandExt;
use std::{
    env, io, process,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn version() -> &'static str {
    option_env!("NOVPN_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}
fn launch_command(rule: Mode, args: &[String]) -> io::Result<process::Command> {
    let path = env::current_exe()?;
    let mut cmd = process::Command::new(if rule.marked() {
        "/usr/local/bin/novpn"
    } else {
        "/usr/local/bin/viavpn"
    });
    match rule {
        Mode::SystemDns => {
            cmd.arg("--dns=system");
        }
        Mode::Strict => {
            cmd.arg("--torrent");
        }
        _ => {}
    }
    for (name, _) in env::vars_os() {
        let n = name.to_string_lossy();
        if n.starts_with("NOVPN_")
            || matches!(
                n.as_ref(),
                "SteamAppId"
                    | "SteamGameId"
                    | "STEAM_COMPAT_APP_ID"
                    | "HOSTALIASES"
                    | "LOCALDOMAIN"
                    | "RES_OPTIONS"
                    | "SSLKEYLOGFILE"
            )
            || n.to_ascii_lowercase().ends_with("_proxy")
        {
            cmd.env_remove(name);
        }
    }
    cmd.arg(path).arg("--scoped").args(args);
    Ok(cmd)
}

fn launch(rule: Mode, args: &[String]) -> io::Error {
    match launch_command(rule, args) {
        Ok(mut cmd) => cmd.exec(),
        Err(e) => e,
    }
}

// The privacy card promises the user a particular DNS transport. Carry
// that choice across the launcher and check it in the final network scope
// before either the DNS audit or the site worker can send a request.
fn consent(args: &[String]) -> (&[String], Option<bool>) {
    if let Some((flag, request)) = args
        .split_last()
        .filter(|(_, req)| *req == ["direct", "host", "example.com"])
    {
        match flag.as_str() {
            "--expect-dot" => return (request, Some(true)),
            "--expect-plain" => return (request, Some(false)),
            _ => {}
        }
    }
    (args, None)
}

fn run(profile: Profile, mode: Mode, expected: Option<bool>) -> serde_json::Value {
    let started = Instant::now();
    let env = match measure::Network::verified(mode) {
        Ok(e) => std::sync::Arc::new(e),
        Err(e) => return report::unavailable(mode, profile.name(), e),
    };
    let secure = env.resolvers == [dot::STUB];
    if expected.is_some_and(|required| secure != required || env.resolvers.is_empty()) {
        let mut result = report::unavailable(mode, profile.name(), Failure::Scope);
        result["title"] = "Режим DNS не подтверждён".into();
        result["reason"] =
            "Режим DNS отличается от подтверждённого или недоступен. Запросы не отправлялись."
                .into();
        result["action"] = "Обновите сведения о сети и повторите проверку.".into();
        return result;
    }
    let mut meter = measure::Meter::open(&env);
    let services = profile.services();
    let observe_exit = profile.name() == "host" && !mode.marked();
    // In a one-site protected test the name lookup itself already exercises
    // the exact private resolver. A parallel duplicate can disagree during
    // recovery and cannot tell us which answer the HTTPS client used.
    let reuse_lookup = secure && profile.name() == "host";
    let separate_audit = !env.resolvers.is_empty() && !reuse_lookup;
    let checks: Vec<_> = services.iter().map(|s| s.check).collect();
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + Duration::from_secs(12);
    for service in services {
        let tx = tx.clone();
        let net = env.clone();
        thread::spawn(move || {
            let item = transport::service(&net, &service, deadline, observe_exit);
            let _ = tx.send(item);
        });
    }
    if separate_audit {
        let tx = tx.clone();
        let net = env.clone();
        let host = profile.control().to_owned();
        thread::spawn(move || {
            let _ = tx.send(dns::audit(&net, &host, deadline));
        });
    }
    drop(tx);
    let mut results = Vec::new();
    while let Ok(row) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        results.push(row);
    }
    let mut rows = Vec::new();
    let mut take = |kind| {
        results
            .iter()
            .position(|r| r.kind == kind)
            .map(|i| results.swap_remove(i))
            .unwrap_or_else(|| ResultRow::failed(kind, Failure::Deadline))
    };
    if separate_audit {
        rows.push(take(Check::Resolver));
    }
    rows.extend(checks.into_iter().map(&mut take));
    let observation = meter.as_mut().and_then(|m| m.finish());
    let replied = if reuse_lookup {
        rows.iter()
            .filter(|r| r.kind == Check::Site)
            .flat_map(|r| &r.attempts)
            .any(|a| a.resolved)
    } else {
        rows.iter().any(|r| r.kind == Check::Resolver && r.ok())
    };
    let https = rows
        .iter()
        .filter(|r| r.kind == Check::Site)
        .flat_map(|r| r.attempts.iter())
        .any(|a| a.tls_ms.is_some());
    let mut result = report::build(
        mode,
        profile.name(),
        rows,
        observation,
        &env.wan,
        started.elapsed(),
    );
    if profile.name() == "host" && !matches!(mode, Mode::Direct | Mode::Strict) {
        result["dnsScope"] = "system".into();
        result["dnsHint"]="Адрес получен через системный DNS. По маршруту сайта нельзя определить, шифровался ли DNS. Запросами внутри VPN управляет сам VPN.".into();
        if result["rows"][0]["status"] != "ok" {
            result["dnsHint"] =
                "Проверялся системный DNS. Настройки DNS внутри VPN определяет VPN-клиент.".into();
        }
    }
    if profile.name() == "host" && matches!(mode, Mode::Direct | Mode::Strict) {
        result["dnsScope"] = if secure {
            "direct-dot"
        } else if env.resolvers.is_empty() {
            "unknown"
        } else {
            "direct-plain"
        }
        .into();
        if secure {
            result["rows"][0]["path"] = "DNS over TLS".into();
        }
        result["privacy"] = serde_json::json!({"dns":match(secure,replied,env.resolvers.is_empty()){
            (true,true,_)=>"dot-replied",(true,false,_)=>"dot-failed",
            (false,true,false)=>"plain-replied",(false,false,false)=>"plain-failed",
            _=>"unknown",
        },"https":https,"sni":if https {"visible"}else{"unknown"}});
    }
    result
}

// Local GUI state only. It reports a live driver + registered owner, never
// a verified egress. The resolver authenticates each new TLS session itself.
fn dns_tunnel_status() -> std::io::Result<&'static str> {
    use dns_tunnels::{Client, Driver};
    let devices = dns_tunnels::snapshot(&mut rtnl::Netlink::open()?)?;
    let registry = dns_tunnels::load()?;
    let Some(dev) = dns_tunnels::choose(&devices, &registry)? else {
        return Ok("offline");
    };
    if dev.driver == Driver::KernelAwg {
        return Ok(Client::AwgKernel.tag());
    }
    if dev.name.text() == dns_tunnels::HAPP {
        return Ok(Client::Happ.tag());
    }
    registry
        .iter()
        .find(|e| e.device == dev)
        .map(|e| e.client.tag())
        .ok_or_else(invalid)
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["--dns-tunnel-status"] {
        println!("{}", dns_tunnel_status().unwrap_or("unknown"));
        return;
    }
    if args == ["--happ-dns-rules"] && measure::user() {
        match happ_import::local() {
            Ok(data) => println!("{data}"),
            Err(e) => {
                eprintln!("{e}");
                process::exit(1);
            }
        }
        return;
    }
    if args == ["--serve-dot"] {
        if let Err(e) = dot::serve() {
            eprintln!("Не удалось запустить защищённый DNS ({:?}).", e.kind());
            process::exit(1)
        }
        return;
    }
    if args == ["--version"] {
        println!("NoVPN Diagnostics v{}", version());
        return;
    }
    let inside = args.first().is_some_and(|x| x == "--scoped");
    let args = &args[usize::from(inside)..];
    if args == ["--help"] {
        println!("novpn --diagnose RULE SERVICE\nnovpn --diagnose direct steam-downloads  (ручная проверка SteamPipe без скачивания файлов)\nnovpn --diagnose auto dns-split  (vk.ru напрямую, example.com через VPN, два запроса whoami.cloudflare по TLS)\nRULE: system, direct, system-dns, strict, vpn\nSERVICE: steam, battle, rockstar, models или host ИМЯ-ДОМЕНА [--compare-get]\nПо умолчанию используется HEAD. С --compare-get только при ответе 405, 418 или 501 дополнительно запрашивается GET / по тому же адресу без переходов.");
        return;
    }
    if args == ["direct", "steam-downloads"] && measure::user() {
        println!("{}", downloads::check(inside));
        return;
    }
    if inside && args == ["vpn", "--steam-sources"] && measure::user() {
        if let Ok(rows) = downloads::vpn_names() {
            println!("{rows}");
            return;
        }
        process::exit(1)
    }
    if !inside && args == ["auto", "dns-split"] && measure::user() {
        println!("{}", split::diagnose());
        return;
    }
    if inside && args.len() == 2 && args[1] == "--dns-leg" && measure::user() {
        if let Some(mode @ (Mode::Direct | Mode::Vpn)) = Mode::parse(&args[0]) {
            if split::child(mode).is_ok() {
                return;
            }
            process::exit(1);
        }
    }
    let (request, expected) = consent(args);
    let Some((mode, profile)) = request
        .split_first()
        .and_then(|(m, p)| Some((Mode::parse(m)?, Profile::parse(p)?)))
    else {
        eprintln!("Неизвестный режим или домен. Используйте novpn --diagnose --help.");
        process::exit(2)
    };
    if !measure::user() {
        eprintln!("Запустите проверку от обычного пользователя без sudo.");
        process::exit(2)
    }
    if !inside {
        eprintln!("Не удалось открыть группу проверки. {}", launch(mode, args));
        process::exit(1)
    }
    println!("{}", run(profile, mode, expected));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_only_applies_to_the_fixed_privacy_check() {
        let mut request = ["direct", "host", "example.com", "--expect-dot"].map(String::from);
        assert_eq!(consent(&request), (&request[..3], Some(true)));
        assert_eq!(consent(&request[..3]), (&request[..3], None));
        request[3] = "--expect-plain".into();
        assert_eq!(consent(&request), (&request[..3], Some(false)));
        for (index, bad) in [
            (0, "vpn"),
            (1, "steam"),
            (2, "other.example.com"),
            (3, "--other"),
        ] {
            let mut args = request.clone();
            args[index] = bad.into();
            assert_eq!(consent(&args), (&args[..], None));
            assert!(Profile::parse(&args[1..]).is_none());
        }
    }
}
