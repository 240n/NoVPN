//! Single-threaded Steam entry point in the static launcher. Resolve the
//! launch policy in-process, even in a runtime without the host's glibc.
use crate::assignments::{id, iface, parse};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::unix::{ffi::OsStrExt, process::CommandExt};
use std::{env, fs, path::Path, process::Command};

fn explicit(cmd: &OsStr) -> Option<(&'static str, &OsStr)> {
    let raw = cmd.as_bytes();
    let raw = raw.strip_prefix(b"/usr/local/bin/").unwrap_or(raw);
    for (prefix, mode) in [(b"novpn ".as_slice(), "direct"), (b"viavpn ", "vpn")] {
        if let Some(tail) = raw.strip_prefix(prefix) {
            return Some((mode, OsStr::from_bytes(tail)));
        }
    }
    None
}
fn preference(app: u32) -> Option<&'static str> {
    let home = env::var_os("HOME")?;
    let path = Path::new(&home)
        .join(".local/share/novpn/steam")
        .join(app.to_string());
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut entry = String::new();
    fs::File::open(path)
        .ok()?
        .take(16)
        .read_to_string(&mut entry)
        .ok()?;
    match entry.as_str() {
        "direct\n" => Some("direct"),
        "vpn\n" => Some("vpn"),
        _ => None,
    }
}

fn value(paths: &[&str]) -> io::Result<String> {
    for path in paths {
        match fs::read_to_string(path) {
            Ok(raw) => return Ok(raw),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(String::new())
}

pub fn prepare(
    helper: &OsStr,
    args: &[OsString],
    settings: &[&str],
    devices: &[&str],
) -> io::Result<Vec<OsString>> {
    let cmd = match args {
        [line] => Some((line.as_os_str(), &args[1..])),
        [option, line, rest @ ..] if option == "-c" => Some((line.as_os_str(), rest)),
        _ => None,
    };
    let Some((mut line, rest)) =
        cmd.filter(|_| env::var_os("NOVPN_ROUTE").as_deref() == Some(OsStr::new("direct")))
    else {
        let mut sh = Command::new("/bin/sh");
        if args.len() == 1 {
            sh.arg("-c");
        }
        return Err(sh.args(args).exec());
    };
    let fields = parse(&value(settings)?)?;
    let setting = |k: &str, default: &'static str| fields.get(k).map_or(default, |s| s.as_str());
    let enabled = |k: &str| match setting(k, "1") {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(io::Error::other(format!("invalid NOVPN_{k}"))),
    };
    let app = ["SteamAppId", "SteamGameId", "STEAM_COMPAT_APP_ID"]
        .into_iter()
        .filter_map(env::var_os)
        .find(|s| !s.is_empty())
        .and_then(|s| id(s.to_str()?));
    let via = setting("STEAM_VIA_VPN", "");
    let (route, source) = if let Some((mode, tail)) = explicit(line) {
        line = tail;
        // A pre-2.2 user bridge may already have prepended a saved rule.
        let saved = app.is_some() && env::var("NOVPN_STEAM_RULE").ok().and_then(|s| id(&s)) == app;
        (mode, if saved { "rule" } else { "explicit" })
    } else if let Some(mode) = app.and_then(preference) {
        (mode, "rule")
    } else if !enabled("STEAM_GAMES")?
        || app.is_some_and(|n| via.split_whitespace().any(|a| id(a) == Some(n)))
    {
        ("vpn", "global")
    } else {
        ("direct", "client")
    };
    // This binary never starts any threads. exec inherits these overrides,
    // including the fallback via systemd-run and the Steam launch wrapper.
    env::remove_var("NOVPN_STEAM_RULE");
    if let Some(app) = app {
        env::set_var("NOVPN_GAME_ID", app.to_string())
    } else {
        env::remove_var("NOVPN_GAME_ID")
    }
    env::set_var("NOVPN_ROUTE", route);
    env::set_var("NOVPN_GAME_MODE", route);
    env::set_var("NOVPN_GAME_SOURCE", source);
    let check = if route == "direct" {
        env::set_var("STEAM_LAUNCH_WRAPPER_SCOPE", "0");
        let active = value(devices)?;
        let device = if active.trim().is_empty() {
            setting("IFACE", "")
        } else {
            active.trim()
        };
        if env::var_os("NOVPN_DNS").as_deref() == Some(OsStr::new("system")) {
            env::remove_var("SYSTEMD_NSS_RESOLVE_INTERFACE")
        } else if iface(device) {
            env::set_var("SYSTEMD_NSS_RESOLVE_INTERFACE", device)
        }
        if enabled("BPF")? {
            let mark = setting("MARK", "0x2024");
            if mark == "vpn" {
                return Err(io::Error::other("invalid NOVPN_MARK"));
            }
            Some(mark)
        } else {
            None
        }
    } else {
        env::set_var("STEAM_LAUNCH_WRAPPER_SCOPE", "1");
        for name in [
            "SYSTEMD_NSS_RESOLVE_INTERFACE",
            "NOVPN_DNS",
            "NOVPN_STEAM_CLIENT",
        ] {
            env::remove_var(name)
        }
        Some("vpn")
    };
    if let Some(mode) = check.filter(|_| setting("STEAM_FIRST_SOCKET", "1") != "0") {
        enabled("STEAM_FIRST_SOCKET")?;
        env::set_var("PRESSURE_VESSEL_SYSTEMD_SCOPE", "0");
        let mut result = vec![
            helper.to_owned(),
            "shell".into(),
            mode.into(),
            line.to_owned(),
        ];
        result.extend_from_slice(rest);
        return Ok(result);
    }
    Err(Command::new("/bin/sh")
        .arg("-c")
        .arg(line)
        .args(rest)
        .exec())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_literal_prefix() {
        let (mode, line) = explicit(OsStr::from_bytes(b"viavpn x \xff")).unwrap();
        assert_eq!(mode, "vpn");
        assert_eq!(line.as_bytes(), b"x \xff");
        assert_eq!(
            explicit("/usr/local/bin/novpn 'foo bar'".as_ref())
                .unwrap()
                .0,
            "direct"
        );
        for value in [
            "novpnx echo",
            "echo viavpn ",
            "env viavpn ",
            "/tmp/novpn echo",
            "viavpn;",
        ] {
            assert!(explicit(value.as_ref()).is_none());
        }
    }
}
