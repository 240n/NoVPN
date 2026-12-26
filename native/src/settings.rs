//! Only the unprivileged helper can open a user's rule files. The privileged
//! service accepts a bounded list of numeric AppIDs and two literal modes.
use crate::events;
use crate::model::{number, App, Route};
use crate::scan::Roots;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

pub fn rules_at(folder: &Path) -> BTreeMap<App, Route> {
    let mut result = BTreeMap::new();
    let Ok(items) = fs::read_dir(folder) else {
        return result;
    };
    for entry in items.flatten().take(4096) {
        let Some(id) = entry.file_name().to_str().and_then(number) else {
            continue;
        };
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let mut mode = String::new();
        // O_NOFOLLOW | O_NONBLOCK, to avoid symlink and FIFO replacements.
        let Ok(file) = fs::OpenOptions::new()
            .read(true)
            .custom_flags(events::NOFOLLOW | events::NONBLOCK)
            .open(entry.path())
        else {
            continue;
        };
        if !file.metadata().is_ok_and(|s| s.is_file() && s.len() <= 16) {
            continue;
        }
        if file.take(17).read_to_string(&mut mode).is_ok() {
            if let Some(route) = Route::parse(mode.trim_end()) {
                result.insert(id, route);
            }
        }
    }
    result
}

pub fn preferences(roots: &Roots) -> io::Result<BTreeMap<App, Route>> {
    if roots.simulation {
        return Ok(rules_at(&roots.run.join("rules")));
    }
    if events::user() != 0 {
        return Ok(rules_at(
            &Path::new(&std::env::var_os("HOME").unwrap_or_default())
                .join(".local/share/novpn/steam"),
        ));
    }
    let bytes = user_command(roots)?
        .arg("--read-prefs")
        .stdin(Stdio::null())
        .output()?;
    if !bytes.status.success() || bytes.stdout.len() > 81920 {
        return Err(io::Error::other("unavailable preferences"));
    }
    let mut prefs = BTreeMap::new();
    for line in String::from_utf8_lossy(&bytes.stdout).lines() {
        if let Some((id, mode)) = line.split_once(' ') {
            if let (Some(k), Some(r)) = (number(id), Route::parse(mode)) {
                prefs.insert(k, r);
            }
        }
    }
    Ok(prefs)
}

pub fn user_command(roots: &Roots) -> io::Result<Command> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.env_clear();
    if events::user() != 0 {
        let home = std::env::var_os("HOME").ok_or_else(|| io::Error::other("missing HOME"))?;
        cmd.env("HOME", home);
        if roots.simulation {
            cmd.env("NOVPN_TEST_PROC", &roots.proc);
        }
        return Ok(cmd);
    }
    let passwd = Command::new("/usr/bin/getent")
        .args(["passwd", &roots.uid.to_string()])
        .stdin(Stdio::null())
        .output()?;
    let text = String::from_utf8_lossy(&passwd.stdout);
    let fields = text.trim_end().split(':').collect::<Vec<_>>();
    if !passwd.status.success()
        || fields.len() != 7
        || number(fields[2]) != Some(roots.uid)
        || !fields[5].starts_with('/')
    {
        return Err(io::Error::other("invalid account"));
    }
    let gid = number(fields[3]).ok_or_else(|| io::Error::other("invalid primary group"))?;
    // CommandExt::uid also discards supplementary groups before exec.
    cmd.env("HOME", fields[5]).gid(gid).uid(roots.uid);
    Ok(cmd)
}
