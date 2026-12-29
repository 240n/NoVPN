#![forbid(unsafe_code)]
use joy_boy::{Mode::*, *};
use std::{
    env,
    ffi::{OsStr, OsString},
    io::{self, Result},
    os::unix::{ffi::OsStrExt, process::CommandExt},
    path::Path,
    process::Command,
};
// Strip only a complete launcher token at the start. Never tokenize or re-quote the game command.
fn prefix(line: &OsStr) -> (Option<Mode>, &OsStr) {
    let mut bytes = line.as_bytes().trim_ascii_start();
    let mut mode = None;
    loop {
        let token = bytes
            .split(u8::is_ascii_whitespace)
            .next()
            .unwrap_or_default();
        let s = token.strip_prefix(b"/usr/local/bin/").unwrap_or(token);
        match s {
            b"viavpn" => mode = Some(Vpn),
            b"novpn" => mode = mode.or(Some(Direct)),
            _ => break,
        }
        bytes = bytes[token.len()..].trim_ascii_start();
    }
    if mode.is_none() {
        (mode, line)
    } else {
        (mode, OsStr::from_bytes(bytes))
    }
}
// The host's Steam observer treats SteamAppId and related environment
// variables as real game launches, even inside a separate network namespace.
// Keep synthetic input in this process only. Neither a real session nor a
// Steam child can opt into this path. Never export test IDs to descendants.
fn arguments<'a>(
    base: &str,
    args: &'a [OsString],
    actual: &[String],
    compat: bool,
) -> Result<(&'a [OsString], Option<u32>, bool)> {
    if let [opt, sample, rest @ ..] = args
        && opt == "--sample"
    {
        let unit = base
            .rsplit('/')
            .next()
            .unwrap_or("")
            .strip_suffix(".service")
            .unwrap_or("");
        check(
            unit != STEAM_UNIT
                && unit
                    .strip_prefix("joyboy-")
                    .is_some_and(|s| s.len() == 12 && s.bytes().all(|c| c.is_ascii_digit()))
                && actual.is_empty()
                && !compat,
            "Тестовый AppID недоступен в сеансе Steam",
        )?;
        let text = sample
            .to_str()
            .ok_or_else(|| io::Error::other("Неверная проба"))?;
        let ids: Vec<_> = text.split(',').map(str::to_owned).collect();
        check(
            !text.is_empty()
                && text.len() <= 33
                && ids.len() <= 3
                && ids
                    .iter()
                    .all(|v| v == "bad" || v == "0" || assignments::id(v).is_some()),
            "Некорректный тестовый AppID",
        )?;
        Ok((rest, consensus(&ids), true))
    } else {
        Ok((args, consensus(actual), false))
    }
}
fn main() -> Result<()> {
    check(
        ns("net")? == var("JOY_NET")?,
        "Игра вне сети разделения Steam",
    )?;
    let g = group()?;
    let b = base(&g)?;
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let actual: Vec<_> = STEAM_HINTS[..3]
        .iter()
        .filter_map(env::var_os)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    let (args, id, sample) = arguments(b, &args, &actual, env::var_os(STEAM_HINTS[3]).is_some())?;
    let (line, rest) = match args {
        [line] => (line, &args[1..]),
        [c, line, rest @ ..] if c == "-c" => (line, rest),
        _ => return Err(io::Error::other("Неизвестная команда Steam")),
    };
    let (mut hint, cmd) = prefix(line);
    check(!cmd.is_empty(), "Нет команды игры")?;
    if ["NOVPN_ROUTE", "NOVPN_GAME_MODE"]
        .iter()
        .any(|s| env::var_os(s).as_deref() == Some(OsStr::new("vpn")))
    {
        hint = Some(Vpn)
    }
    let (mode, why) = decide(
        id,
        hint,
        &var("JOY_RULES")?,
        &var("JOY_SETTINGS")?,
        Path::new(&var("HOME")?),
    )?;
    let automatic = mode == Auto;
    let (mode, why) = launchers::resolve(
        (mode, why),
        id,
        cmd.to_str().unwrap_or_default(),
        Path::new(&var("HOME")?),
    );
    let mode = selection::assign(
        b,
        id,
        automatic,
        mode,
        why,
        env::var_os("JOY_PREFLIGHT").as_deref() == Some(OsStr::new("1")),
    )?;
    eprintln!(
        "NoVPN Steam AppID={} {} ({why})",
        id.unwrap_or(0),
        mode.name()
    );
    let mut sh = Command::new("/bin/sh");
    sh.env("STEAM_LAUNCH_WRAPPER_SCOPE", "0")
        .env("PRESSURE_VESSEL_SYSTEMD_SCOPE", "0")
        .env("JOY_MODE", mode.name());
    if sample {
        for key in STEAM_HINTS.into_iter().chain([
            "NOVPN_GAME_MODE",
            "NOVPN_ROUTE",
            "NOVPN_GAME_ID",
            "NOVPN_STEAM_CLIENT",
        ]) {
            sh.env_remove(key);
        }
    } else if mode == Vpn {
        sh.env("NOVPN_ROUTE", "vpn").env("NOVPN_GAME_MODE", "vpn");
    }
    Err(sh.args([OsStr::new("-c"), cmd]).args(rest).exec())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sample_cannot_override_a_real_launch() {
        let host = format!("app.slice/{STEAM_UNIT}.service");
        let probe = "app.slice/joyboy-987654321900.service";
        let args = vec![
            "--sample".into(),
            "381210".into(),
            "-c".into(),
            "true".into(),
        ];
        let real = vec!["2357570".into()];
        assert!(arguments(&host, &args, &[], false).is_err());
        assert!(arguments(probe, &args, &real, false).is_err());
        assert!(arguments(probe, &args, &[], true).is_err());
        assert!(arguments("app.slice/z.service", &args, &[], false).is_err());
        let (cmd, id, synthetic) = arguments(probe, &args, &[], false).unwrap();
        assert_eq!(id, Some(381210));
        assert!(synthetic);
        assert_eq!(cmd, &args[2..]);
        let (_, id, synthetic) = arguments(&host, cmd, &real, true).unwrap();
        assert_eq!(id, Some(2357570));
        assert!(!synthetic);
    }
    #[test]
    fn wrappers() {
        for line in [
            "viavpn x",
            " /usr/local/bin/viavpn  x",
            "novpn viavpn x",
            "viavpn novpn x",
        ] {
            assert_eq!(prefix(OsStr::new(line)), (Some(Vpn), OsStr::new("x")))
        }
        for line in ["viavpn-x a", "cmd viavpn x", "/tmp/novpn x"] {
            assert_eq!(prefix(OsStr::new(line)), (None, OsStr::new(line)))
        }
        assert_eq!(
            prefix(OsStr::new("novpn 'a b'")),
            (Some(Direct), OsStr::new("'a b'"))
        );
    }
}
