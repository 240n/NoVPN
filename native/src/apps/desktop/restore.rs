//! Structural proof for restoring a legacy menu / desktop / autostart copy.
//! The caller supplies an independent original for the same desktop ID.
//! An incomplete Exec=novpn is never expanded from a guessed application name.
use crate::invalid;
use std::io::{self, Read};

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.strip_prefix(name)?
        .trim_start()
        .strip_prefix('=')
        .map(str::trim)
}
fn wrapper(value: &str) -> Option<(u8, &str)> {
    let (word, mut tail) = value.split_once(char::is_whitespace).unwrap_or((value, ""));
    if !matches!(word, "novpn" | "/usr/local/bin/novpn") {
        return None;
    }
    tail = tail.trim_start();
    for (flag, mode) in [("--torrent", 3), ("--dns=system", 2)] {
        if tail == flag {
            return Some((mode, ""));
        }
        if let Some(cmd) = tail
            .strip_prefix(flag)
            .and_then(|v| v.strip_prefix(char::is_whitespace))
        {
            return Some((mode, cmd.trim_start()));
        }
    }
    Some((1, tail))
}
pub(super) fn matched(original: &str, current: &str) -> Option<u8> {
    if original.contains('\0')
        || current.contains('\0')
        || original.lines().any(|r| r.starts_with("X-Novpn="))
    {
        return None;
    }
    let mut marked = false;
    let mut copy = Vec::new();
    for line in current.lines() {
        if line == "X-Novpn=true" {
            if marked || copy.last().copied() != Some("[Desktop Entry]") {
                return None;
            }
            marked = true
        } else {
            copy.push(line)
        }
    }
    let mut source = original
        .lines()
        .filter(|l| !marked || field(l, "DBusActivatable").is_none())
        .collect::<Vec<_>>();
    while copy.last() == Some(&"") {
        copy.pop();
    }
    while source.last() == Some(&"") {
        source.pop();
    }
    if copy.len() != source.len() {
        return None;
    }
    let mut mode = None;
    let mut main = false;
    let mut entry = false;
    let mut title = false;
    let mut executable = false;
    for (before, after) in source.into_iter().zip(copy) {
        if before.starts_with('[') {
            entry = before == "[Desktop Entry]";
            if entry && main {
                return None;
            }
            main |= entry;
        }
        if entry && field(before, "Name").is_some_and(|s| !s.is_empty()) {
            title = true
        }
        if let Some(cmd) = field(before, "Exec") {
            if cmd.is_empty() || wrapper(cmd).is_some() {
                return None;
            }
            if entry {
                if executable {
                    return None;
                }
                executable = true;
            }
            if before == after {
                continue;
            }
            let (n, tail) = wrapper(field(after, "Exec")?)?;
            if !tail.is_empty() && tail != cmd || mode.is_some_and(|old| old != n) {
                return None;
            }
            mode = Some(n)
        } else if before != after {
            return None;
        }
    }
    if !main || !title || !executable {
        return None;
    }
    mode
}
pub(in crate::apps) fn check() -> io::Result<()> {
    let mut bytes = Vec::new();
    const MAX: usize = 2 * 1024 * 1024;
    io::stdin()
        .take((2 * MAX + 5) as u64)
        .read_to_end(&mut bytes)?;
    let len = u32::from_be_bytes(bytes.get(..4).ok_or_else(invalid)?.try_into().unwrap()) as usize;
    if len > MAX || bytes.len() < 4 + len || bytes.len() > 4 + len + MAX {
        return Err(invalid());
    }
    let (a, b) = bytes[4..].split_at(len);
    let convert = |s| std::str::from_utf8(s).map_err(|_| invalid());
    println!("{}", matched(convert(a)?, convert(b)?).unwrap_or(0));
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const RAW:&str="[Desktop Entry]\nName=Steam\nExec=/usr/bin/steam %U\nDBusActivatable=true\n[Desktop Action Store]\nExec=/usr/bin/steam steam://store\n";
    #[test]
    fn bare_command_requires_same_entry_and_actions() {
        for value in ["novpn", "/usr/local/bin/novpn", "novpn /usr/bin/steam %U"] {
            let copy = RAW.replacen("/usr/bin/steam %U", value, 1);
            assert_eq!(matched(RAW, &copy), Some(1));
            assert_eq!(
                matched(RAW, &copy.replace("steam://store", "steam://other")),
                None
            );
            assert_eq!(
                matched(RAW, &copy.replace("Name=Steam", "Name=Other")),
                None
            );
        }
        assert_eq!(
            matched(RAW, &RAW.replace("Exec=", "Exec=novpn --other ")),
            None
        );
        assert_eq!(matched(RAW, &RAW.replace("Exec=", "Exec=novpnx ")), None);
        assert_eq!(matched(RAW, RAW), None);
    }
    #[test]
    fn preserves_local_changes_and_disallows_mixed_modes() {
        let auto = RAW
            .replace("Exec=", "Exec=/usr/local/bin/novpn --torrent ")
            .replace("DBusActivatable=true\n", "")
            .replace("[Desktop Entry]", "[Desktop Entry]\nX-Novpn=true");
        assert_eq!(matched(RAW, &auto), Some(3));
        assert_eq!(matched(RAW, &auto.replacen("--torrent ", "", 1)), None);
        assert_eq!(matched(RAW, &format!("{auto}Comment=edited\n")), None);
        assert_eq!(matched("", "Exec=novpn\n"), None);
    }
}
