//! Run only at the user's request. The desktop and the CLI both enter
//! the installed launcher before any DNS or service request is allowed.
#[path = "../../src/assignments.rs"]
mod assignments;
mod dns;
mod measure;
mod plan;
mod report;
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
fn launch(rule: Mode, args: &[String]) -> io::Error {
    let path = match env::current_exe() {
        Ok(p) => p,
        Err(e) => return e,
    };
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
    cmd.arg(path).arg("--scoped").args(args).exec()
}

fn run(profile: Profile, mode: Mode) -> serde_json::Value {
    let started = Instant::now();
    let env = match measure::Network::verified(mode) {
        Ok(e) => std::sync::Arc::new(e),
        Err(e) => return report::unavailable(mode, profile.name(), e),
    };
    let mut meter = measure::Meter::open(&env);
    let services = profile.services();
    let checks: Vec<_> = services.iter().map(|s| s.check).collect();
    let (tx, rx) = mpsc::channel();
    let deadline = Instant::now() + Duration::from_secs(12);
    for service in services {
        let tx = tx.clone();
        let net = env.clone();
        thread::spawn(move || {
            let item = transport::service(&net, &service, deadline);
            let _ = tx.send(item);
        });
    }
    if !env.resolvers.is_empty() {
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
    if !env.resolvers.is_empty() {
        rows.push(take(Check::Resolver));
    }
    rows.extend(checks.into_iter().map(&mut take));
    let observation = meter.as_mut().and_then(|m| m.finish());
    report::build(
        mode,
        profile.name(),
        rows,
        observation,
        &env.wan,
        started.elapsed(),
    )
}

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["--version"] {
        println!("NoVPN Diagnostics v{}", version());
        return;
    }
    let inside = args.first().is_some_and(|x| x == "--scoped");
    let args = &args[usize::from(inside)..];
    if args == ["--help"] {
        println!("novpn --diagnose RULE SERVICE\nRULE: system, direct, system-dns, strict, vpn\nSERVICE: steam, battle, rockstar, models или host ИМЯ-ДОМЕНА");
        return;
    }
    let Some((mode, profile)) = args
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
    println!("{}", run(profile, mode));
}
