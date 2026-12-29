//! Native novpn entry point. Keep raw argv and preserve the calling user.
use crate::{
    assignments::id,
    config::{self, Config, UPLINK},
    games, invalid, read, scope, session, torrent, uid,
};
use std::ffi::{OsStr, OsString};
use std::{
    env, io, os::unix::fs::PermissionsExt, os::unix::process::CommandExt, path::Path, process,
};
pub fn run(args: &[OsString]) -> io::Result<()> {
    let Some((head, rest)) = args.split_first() else {
        usage()
    };
    match head.to_str() {
        Some("-h" | "--help") => usage(),
        Some("--apps") => return crate::apps::client(rest),
        Some("--list" | "-l") => return games::list(uid()),
        Some("--diagnose") => {
            return Err(process::Command::new("/usr/local/lib/novpn/novpn-diagnose")
                .args(rest)
                .exec());
        }
        Some("--games") => return games::detail(uid()),
        Some("--browsers") if rest.is_empty() => return crate::browsers::report(&[]),
        Some("--torrent") => {
            if rest.is_empty() {
                usage()
            }
            let mut input = vec![OsString::from("launch")];
            input.extend_from_slice(rest);
            return torrent::run(&input);
        }
        _ => (),
    }
    start(args, None)
}

// bubblewrap forks. Give Chromium, Electron and the monitor the PID of
// the process that actually execs the app, not the namespace supervisor.
pub fn start(args: &[OsString], mounted: Option<bool>) -> io::Result<()> {
    let system = args.first().is_some_and(|s| s == "--dns=system");
    let original_args = args;
    let args = if system { &args[1..] } else { args };
    let Some(exe) = args.first() else { usage() };
    let uid = uid();
    if uid == 0 || uid != crate::euid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Let the split profile own Steam DNS, even if a legacy direct shortcut was used.
    let name = Path::new(exe).file_name().unwrap_or(exe);
    if mounted.is_none()
        && matches!(
            name.to_str(),
            Some(
                "steam"
                    | "steam.sh"
                    | "steam-runtime"
                    | "steam-native"
                    | "bin_steam.sh"
                    | "steam-launcher"
            )
        )
        && crate::apps::managed_steam(exe)?
    {
        return Err(process::Command::new(exe).args(&args[1..]).exec());
    }
    let cfg = Config::load()?;
    if let Some(expected_system) = mounted {
        if system != expected_system || (!system && !cfg.dns_tls) || !torrent::mounted_dns(system)?
        {
            return Err(invalid());
        }
    } else if (cfg.dns_tls && !system) || (system && crate::dns_mode::inherited()) {
        let mut next = vec![
            OsString::from(crate::CORE),
            OsString::from(if system {
                "launch-system-dns"
            } else {
                "launch-encrypted-dns"
            }),
        ];
        next.extend_from_slice(original_args);
        return torrent::mount_dns(&next, system);
    }
    if !session::ready(uid) {
        if cfg.dns_tls && !system {
            return Err(io::Error::other(
                "Без метки NoVPN защищённый DNS не гарантирован. Проверьте службы.",
            ));
        }
        eprintln!(
            "novpn: Маркировка novpn-mark@{uid} не подтверждена. Возможен системный маршрут."
        );
    }
    let mut cmd = scope(args);
    let mut description = OsString::from("--description=novpn: ");
    description.push(name);
    let launch = crate::chromium::Launch::for_args(args)?;
    launch.configure(&mut cmd);
    let unit = match &launch {
        crate::chromium::Launch::Browser(id) => crate::chromium::unit(id),
        _ => format!("--unit=novpn-{}", process::id()),
    };
    cmd.arg(&unit)
        .arg(if system {
            "--slice=novpn-systemdns.slice"
        } else {
            "--slice=novpn.slice"
        })
        .arg(description)
        .arg("--")
        .env("NOVPN_ROUTE", "direct");
    if system {
        cmd.env("NOVPN_DNS", "system")
            .env_remove("SYSTEMD_NSS_RESOLVE_INTERFACE");
    } else {
        let live = read(UPLINK)?;
        let device = if live.is_empty() { &cfg.iface } else { &live };
        if !config::physical(device) {
            return Err(invalid());
        }
        cmd.env("NOVPN_DNS", "direct")
            .env("SYSTEMD_NSS_RESOLVE_INTERFACE", device);
    }
    let app = ["SteamAppId", "SteamGameId", "STEAM_COMPAT_APP_ID"]
        .into_iter()
        .filter_map(env::var_os)
        .find(|s| !s.is_empty())
        .and_then(|v| id(v.to_str()?));
    let steam = matches!(
        name.to_str(),
        Some("steam" | "steam.sh" | "steam-runtime" | "steam-native")
    );
    if steam {
        cmd.env("NOVPN_STEAM_CLIENT", "1");
        for key in [
            "NOVPN_GAME_ID",
            "NOVPN_GAME_MODE",
            "NOVPN_GAME_SOURCE",
            "NOVPN_STEAM_RULE",
        ] {
            cmd.env_remove(key);
        }
        if env::var_os("STEAM_GAME_LAUNCH_SHELL").is_none_or(|name| name.is_empty()) {
            if let Some(home) = env::var_os("HOME") {
                let path = Path::new(&home).join(".local/bin/novpn-steam-shell");
                if path
                    .metadata()
                    .is_ok_and(|s| s.is_file() && s.permissions().mode() & 0o111 != 0)
                {
                    cmd.env("STEAM_GAME_LAUNCH_SHELL", path);
                }
            }
        }
    } else {
        if let Some(app) = app {
            cmd.env("NOVPN_GAME_ID", app.to_string())
                .env("NOVPN_GAME_MODE", "direct")
                .env("NOVPN_GAME_SOURCE", "explicit")
                .env("STEAM_LAUNCH_WRAPPER_SCOPE", "0");
        }
        if (!cfg.dns_tls || system)
            && (app.is_some()
                || env::var_os("NOVPN_GAME_MODE").as_deref() == Some(OsStr::new("direct")))
            && cfg.bpf
            && cfg.first
        {
            cmd.args(["/usr/local/lib/novpn/novpn-first", "verify", &cfg.mark_text]);
        }
    }
    if launch != crate::chromium::Launch::Plain {
        crate::browsers::direct(&unit, system);
    }
    if cfg.dns_tls && !system {
        // Check real IPv4/IPv6 stream and datagram marks inside the new
        // scope. A stale service marker alone must not allow the launch.
        cmd.args(["/usr/local/lib/novpn/novpn-first", "verify", &cfg.mark_text]);
    }
    Err(cmd.args(args).exec())
}
fn usage() -> ! {
    eprintln!("usage: novpn [--dns=system] <command> [args...]\n       novpn --torrent {{--check | <command> [args...]}}\n       novpn --apps {{list | verify | inspect PATH | direct PATH | routed PATH | strict PATH | via PATH | remove PATH}}\n       novpn --list | --games | --browsers\n       novpn --diagnose RULE SERVICE");
    process::exit(2)
}
#[cfg(test)]
mod tests {
    #[test]
    fn no_second_expansion() {
        for args in [vec!["test", "$name", ""], vec!["test", "two words"]] {
            let argv = args
                .iter()
                .map(std::ffi::OsString::from)
                .collect::<Vec<_>>();
            let cmd = crate::scope(&argv);
            assert_eq!(
                cmd.get_args().any(|a| a == "--expand-environment=no"),
                args.contains(&"$name")
            );
        }
    }
}
