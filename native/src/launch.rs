//! Locate the first argument of Steam's launcher, not the game's arguments.
//! Recognize a small literal POSIX prefix only. Never expand, evaluate or
//! interpolate user tokens. Everything after "-- " goes to the original shell.
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

fn space(b: u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn skip(line: &[u8], i: &mut usize) {
    while line.get(*i).is_some_and(|&b| space(b)) {
        *i += 1;
    }
}

fn word(line: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    skip(line, i);
    let mut out = Vec::new();
    let mut quote = 0;
    while let Some(&b) = line.get(*i) {
        if space(b) && quote == 0 {
            break;
        }
        *i += 1;
        match (quote, b) {
            (_, b'\r' | b'\n') => return None,
            (b'\'', b'\'') | (b'"', b'"') => quote = 0,
            (b'\'', _) => out.push(b),
            (0, b'\'' | b'"') => quote = b,
            (_, b'$' | b'\x60') => return None,
            (_, b'\\') => {
                let next = *line.get(*i)?;
                if matches!(next, b'\n' | b'\r') {
                    return None;
                }
                if quote == b'"' && !matches!(next, b'"' | b'\\' | b'$' | b'\x60') {
                    out.push(b'\\');
                }
                out.push(next);
                *i += 1;
            }
            (
                0,
                b'|' | b'&' | b'<' | b'>' | b';' | b'(' | b')' | b'*' | b'?' | b'[' | b'#' | b'~'
                | b'{' | b'}',
            ) => return None,
            _ => out.push(b),
        }
    }
    (quote == 0 && !out.is_empty()).then_some(out)
}

fn assignment(token: &[u8]) -> bool {
    token.iter().position(|&b| b == b'=').is_some_and(|n| {
        n != 0
            && !token[0].is_ascii_digit()
            && token[..n]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    })
}

#[derive(Debug, PartialEq)]
struct Boundary {
    start: usize,
    no_scope: Vec<std::ops::Range<usize>>,
}

fn boundary(line: &[u8]) -> Option<Boundary> {
    let line = &line[..line.len().min(16384)];
    let mut i = 0;
    let mut overlay = false;
    for _ in 0..64 {
        let w = word(line, &mut i)?;
        if assignment(&w) {
            continue;
        }
        let name = w.rsplit(|&b| b == b'/').next()?;
        match name {
            b"steam-launch-wrapper" => {
                let mut no_scope = Vec::new();
                for _ in 0..32 {
                    skip(line, &mut i);
                    let begin = i;
                    let opt = word(line, &mut i)?;
                    match opt.as_slice() {
                        b"--" => {
                            skip(line, &mut i);
                            return line
                                .get(i)
                                .filter(|v| !b"#;&|<>\r\n".contains(v))
                                .map(|_| Boundary { start: i, no_scope });
                        }
                        b"--no-scope" => no_scope.push(begin..i),
                        b"--scope" | b"--no-journal" | b"--no-game-bin" => (),
                        b"--app-id" if word(line, &mut i)?.iter().all(u8::is_ascii_digit) => (),
                        _ if opt.strip_prefix(b"--app-id=").is_some_and(|id| {
                            !id.is_empty() && id.iter().all(u8::is_ascii_digit)
                        }) => {}
                        _ => return None,
                    }
                }
                return None;
            }
            b"env" | b"exec" | b"command" | b"gamemoderun" | b"mangohud" => (),
            b"bgmod" => overlay = true,
            b"--" if overlay && w == b"--" => overlay = false,
            _ => return None,
        }
    }
    None
}

pub fn insert(line: &OsStr, helper: &OsStr, mark: u32) -> Option<OsString> {
    let data = line.as_bytes();
    let Boundary {
        start: pos,
        no_scope,
    } = boundary(data)?;
    let path = helper.as_bytes();
    // argv[0] must be the absolute path used by the launch shell. Quote
    // even that path; the target is reformatted from a checked u32.
    if !path.starts_with(b"/") || path.iter().any(|b| matches!(b, b'\'' | b'\n' | b'\r')) {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() + path.len() + 32);
    let mut copied = 0;
    // The launcher flag takes precedence over STEAM_LAUNCH_WRAPPER_SCOPE.
    // A VPN request must leave novpn.slice even in a Steam Runtime without
    // systemd-run. Only replace literal launcher options before its "--".
    if mark == 0 {
        for option in no_scope {
            out.extend_from_slice(&data[copied..option.start]);
            out.extend_from_slice(b"--scope");
            copied = option.end;
        }
    }
    out.extend_from_slice(&data[copied..pos]);
    out.push(b'\'');
    out.extend_from_slice(path);
    out.extend_from_slice(b"' check ");
    let expected = if mark == 0 {
        "vpn".to_string()
    } else {
        mark.to_string()
    };
    out.extend_from_slice(expected.as_bytes());
    out.push(b' ');
    out.extend_from_slice(&data[pos..]);
    Some(OsString::from_vec(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_literal_launcher_prefix_is_changed() {
        for prefix in [
            "/steamrt64/steam-launch-wrapper -- ",
            "  '/path with space/steam-launch-wrapper' --no-journal --scope -- ",
            "A=b env X='a b' gamemoderun /x/steam-launch-wrapper --app-id 570 --\t",
            "\"/tools/game name/bgmod\" -- env gamemoderun /x/steam-launch-wrapper -- ",
            "exec /x\\ y/steam-launch-wrapper -- ",
            "/tools/bgmod steam-launch-wrapper --app-id=570 -- ",
        ] {
            let tail = r#"/path/reaper SteamLaunch AppId=570 -- 'odd $name' "$@" -- "a; b" ""#;
            let line = format!("{prefix}{tail}");
            for (mark, mode) in [(0, "vpn"), (0x2024, "8228")] {
                assert_eq!(
                    insert(line.as_ref(), "/first guard".as_ref(), mark).unwrap(),
                    OsString::from(format!("{prefix}'/first guard' check {mode} {tail}"))
                );
            }
        }
    }
    #[test]
    fn only_overrides_no_scope_for_vpn_before_delimiter() {
        let line = "'/a --no-scope/steam-launch-wrapper' '--no-scope' -- reaper -- --no-scope";
        for (mark, flag, mode) in [(0, "--scope", "vpn"), (1, "'--no-scope'", "1")] {
            let actual = insert(line.as_ref(), "/first".as_ref(), mark).unwrap();
            assert_eq!(actual,OsString::from(format!("'/a --no-scope/steam-launch-wrapper' {flag} -- '/first' check {mode} reaper -- --no-scope")));
        }
    }
    #[test]
    fn reject_ambiguous_or_nested_shell() {
        for line in [
            "printf %s 'steam-launch-wrapper -- echo hi'",
            "bash -c 'steam-launch-wrapper -- echo hi'",
            "echo hi; /x/steam-launch-wrapper -- cmd",
            "x=$(steam-launch-wrapper -- abc) cmd",
            "'/abc/steam-launch-wrapper -- cmd'",
            "env /x/steam-launch-wrapper --bad -- run",
            "steam-launch-wrapper --",
            "steam-launch-wrapper -- ;true",
            "steam-launch-wrapper -- #ignored",
            "env \x60whoami\x60 steam-launch-wrapper -- abc",
            "steam-launch-wrapper --app-id unknown -- abc",
            "/path/not-steam-launch-wrapper -- cmd",
        ] {
            assert_eq!(boundary(line.as_bytes()), None, "{line}");
        }
    }
    #[test]
    fn non_utf8_arguments_are_preserved() {
        let line = OsStr::from_bytes(b"steam-launch-wrapper -- \xff\xfe");
        let result = insert(line, OsStr::new("/x"), 1).unwrap();
        assert_eq!(
            result.as_bytes(),
            b"steam-launch-wrapper -- '/x' check 1 \xff\xfe"
        );
    }
}
