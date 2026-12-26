//! Unprivileged viavpn launcher. Change only the new child scope. The
//! parent's mark, DNS settings and existing connections stay untouched.
use std::env;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{self, Command};

const CHECK: &str = "/usr/local/lib/novpn/novpn-first";
pub(super) const RUNNER: &str = "/usr/bin/systemd-run";
const APP_IDS: [&str; 4] = [
    "SteamAppId",
    "SteamGameId",
    "STEAM_COMPAT_APP_ID",
    "NOVPN_GAME_ID",
];

fn app_id(inputs: impl Iterator<Item = OsString>) -> Option<u32> {
    let raw = inputs.into_iter().find(|value| !value.is_empty())?;
    let text = raw.to_str()?;
    let id = text.parse::<u32>().ok()?;
    (id != 0 && id.to_string() == text).then_some(id)
}

pub(super) fn vpn_scope<'a>(mut args: impl Iterator<Item = &'a OsStr>) -> Command {
    let mut cmd = Command::new(RUNNER);
    cmd.args(["--user", "--scope", "--quiet", "--collect"])
        .arg(format!("--unit=viavpn-{}", process::id()))
        .arg("--slice=app.slice");
    // systemd-run can expand even already-tokenized arguments. Only require
    // the v254 switch for arguments at risk, including shell command strings.
    if args.any(|a| a.as_encoded_bytes().contains(&b'$')) {
        cmd.arg("--expand-environment=no");
    }
    cmd
}

fn scope(args: &[OsString], id: Option<u32>) -> Command {
    let mut description = OsString::from("--description=viavpn: ");
    description.push(Path::new(&args[0]).file_name().unwrap_or(&args[0]));
    let mut cmd = vpn_scope(args.iter().map(OsString::as_os_str));
    cmd.env("NOVPN_ROUTE", "vpn")
        .env("STEAM_LAUNCH_WRAPPER_SCOPE", "1")
        .env_remove("NOVPN_STEAM_RULE")
        .env_remove("NOVPN_STEAM_CLIENT")
        .env_remove("SYSTEMD_NSS_RESOLVE_INTERFACE")
        .env_remove("NOVPN_DNS");
    if let Some(id) = id {
        cmd.env("NOVPN_GAME_ID", id.to_string())
            .env("NOVPN_GAME_SOURCE", "explicit")
            .env("NOVPN_GAME_MODE", "vpn");
    } else {
        for key in ["NOVPN_GAME_ID", "NOVPN_GAME_SOURCE", "NOVPN_GAME_MODE"] {
            cmd.env_remove(key);
        }
    }
    cmd.arg(description)
        .args(["--", CHECK, "verify", "vpn"])
        .args(args);
    cmd
}

pub fn run(args: &[OsString]) -> io::Result<()> {
    if args
        .first()
        .is_none_or(|a| a == OsStr::new("-h") || a == OsStr::new("--help"))
    {
        eprintln!("usage: viavpn <command> [args...]");
        process::exit(2);
    }
    let id = app_id(APP_IDS.into_iter().filter_map(env::var_os));
    Err(scope(args, id).exec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn prefer_the_first_nonempty_marker_and_never_resurrect_stale_data() {
        let from = |list: &[&str]| app_id(list.iter().map(OsString::from));
        assert_eq!(from(&["", "381210", "570"]), Some(381210));
        for other in ["0", "012", "+1", "-1", "broken", "4294967296"] {
            assert_eq!(from(&[other, "570"]), None);
        }
    }

    #[test]
    fn raw_arguments_are_checked_inside_the_vpn_scope() {
        let mut args = vec!["/tmp/test game".into(), "".into(), "$name;*".into()];
        args.push(OsString::from_vec(vec![0xff, 0x41]));
        let command = scope(&args, Some(381210));
        let words: Vec<_> = command.get_args().collect();
        let sep = words.iter().position(|v| *v == "--").unwrap();
        assert!(words[..sep].contains(&OsStr::new("--slice=app.slice")));
        assert!(words[..sep].contains(&OsStr::new("--expand-environment=no")));
        assert!(!scope(&args[..2], None)
            .get_args()
            .any(|arg| arg == "--expand-environment=no"));
        assert_eq!(words[sep + 1..sep + 4], [CHECK, "verify", "vpn"]);
        assert_eq!(&words[sep + 4..], &args);
        let vars: BTreeMap<_, _> = command.get_envs().collect();
        assert_eq!(
            vars[OsStr::new("NOVPN_GAME_ID")],
            Some(OsStr::new("381210"))
        );
        assert_eq!(vars[OsStr::new("NOVPN_ROUTE")], Some(OsStr::new("vpn")));
        for key in [
            "NOVPN_DNS",
            "NOVPN_STEAM_CLIENT",
            "SYSTEMD_NSS_RESOLVE_INTERFACE",
        ] {
            assert_eq!(vars[OsStr::new(key)], None);
        }
        let no_id = scope(&args, None);
        assert!(no_id
            .get_envs()
            .any(|(key, val)| key == "NOVPN_GAME_ID" && val.is_none()));
    }
}
