//! Root operations derive every cgroup and pin name from the numeric UID.
use crate::{
    assignments::id,
    config::{self, Config, RUN},
    nft::Client,
    read, socket_mark,
    support::{store, unlink},
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

fn group(uid: u32) -> PathBuf {
    Path::new("/sys/fs/cgroup")
        .join(config::session(uid))
        .join("novpn.slice")
}
fn pin(uid: u32) -> PathBuf {
    Path::new("/sys/fs/bpf").join(format!("novpn-{uid}"))
}
fn marker(uid: u32) -> String {
    format!("{RUN}/mark-{uid}")
}
fn identity(uid: u32) -> io::Result<(u64, u64)> {
    let dir = group(uid);
    Ok((
        dir.metadata()?.ino(),
        dir.join("novpn-systemdns.slice").metadata()?.ino(),
    ))
}
/// Fast unprivileged readiness hint for the CLI. This is not a substitute
/// for the SO_MARK checks made in the game and torrent cgroups.
pub fn ready(uid: u32) -> bool {
    identity(uid).is_ok_and(|(a, b)| read(marker(uid)).is_ok_and(|s| s == format!("{a} {b}")))
}
pub fn changed(uid: u32, bpf: bool) -> io::Result<bool> {
    match identity(uid) {
        Ok((a, b)) => Ok(read(marker(uid))? != format!("{a} {b}")
            || (bpf
                && (!crate::apps::wrapper_path(uid).try_exists()?
                    || !socket_mark::status(&group(uid), a, &pin(uid))
                        .is_ok_and(|r| r.is_some())))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn bpffs() -> io::Result<()> {
    let mounted = || -> io::Result<bool> {
        Ok(fs::read_to_string("/proc/self/mountinfo")?
            .lines()
            .any(|l| l.split_whitespace().nth(4) == Some("/sys/fs/bpf") && l.contains(" - bpf ")))
    };
    if !mounted()? {
        fs::create_dir_all("/sys/fs/bpf")?;
        if !Command::new("/usr/bin/mount")
            .args(["-t", "bpf", "bpf", "/sys/fs/bpf"])
            .status()?
            .success()
            && !mounted()?
        {
            return Err(io::Error::other("Не удалось подключить bpffs."));
        }
    }
    Ok(())
}
pub fn attach(client: &Client, cfg: &Config, uid: u32, restore: bool) -> io::Result<()> {
    let dir = group(uid);
    let rel = format!("{}/novpn.slice", config::session(uid));
    if restore && !dir.join("novpn-systemdns.slice").is_dir() {
        return Ok(());
    }
    for _ in 0..cfg.wait {
        if dir.join("novpn-systemdns.slice").is_dir() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let (a, b) = identity(uid)?;
    let users = client
        .chain("session")
        .ok_or_else(|| io::Error::other("Не найдена цепочка NoVPN."))?;
    let mark = &cfg.mark_text;
    // Executables classified by the user-wide BPF hooks may live outside
    // novpn.slice. Authorize only their marked local DNS, after the explicit
    // --dns=system exception. Never promote another user's SO_MARK alone.
    let mut script = format!(
        r#"add chain inet novpn u{uid}
flush chain inet novpn u{uid}
add rule inet novpn u{uid} socket cgroupv2 level 5 "{rel}/novpn-systemdns.slice" ip daddr 127.0.0.53 meta l4proto {{ udp, tcp }} th dport 53 meta mark set 0 ct mark set 0 return
add rule inet novpn u{uid} meta mark {mark} oifname "lo" ip daddr {{ 127.0.0.53, 127.0.0.56, 127.0.0.57 }} meta l4proto {{ udp, tcp }} th dport 53 meta skuid {uid} socket mark {mark} socket cgroupv2 level 2 "user.slice/user-{uid}.slice" ct mark set meta mark
add rule inet novpn u{uid} socket cgroupv2 level 4 "{rel}" meta mark set {mark} ct mark set {mark}
"#
    );
    let jump = format!("jump u{uid}");
    if !users.lines().any(|l| l.trim() == jump) {
        script.push_str(&format!("add rule inet novpn session {jump}\n"));
    }
    client.send(&script)?;
    if identity(uid)? != (a, b) {
        return Err(io::Error::other("Группа пользователя изменилась."));
    }
    if cfg.bpf {
        let file = pin(uid);
        bpffs()?;
        if !(restore
            && file.exists()
            && socket_mark::status(&dir, a, &file).is_ok_and(|r| r.is_some()))
        {
            socket_mark::replace(&dir, a, cfg.policy.mark, &file)?;
        }
        crate::apps::prepare_wrapper(uid)?;
    }
    store(&marker(uid), &format!("{a} {b}\n"), 0o644)
}
fn detach_pin(uid: u32) -> io::Result<()> {
    crate::apps::retire_wrapper(uid)?;
    let file = pin(uid);
    if !file.try_exists()? {
        return Ok(());
    }
    let dir = group(uid);
    match dir.metadata() {
        Ok(st) => socket_mark::detach(&dir, st.ino(), &file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => unlink(file),
        Err(e) => Err(e),
    }
}
pub fn detach(client: &Client, uid: u32) -> io::Result<()> {
    unlink(marker(uid))?;
    let name = format!("u{uid}");
    if client.chain(&name).is_some() {
        client.send(&format!("flush chain inet novpn {name}\n"))?
    }
    detach_pin(uid)
}
pub fn pins() -> io::Result<Vec<u32>> {
    let mut ids = Vec::new();
    if Path::new("/sys/fs/bpf").is_dir() {
        for file in fs::read_dir("/sys/fs/bpf")? {
            if let Some(uid) = file?
                .file_name()
                .to_str()
                .and_then(|s| {
                    s.strip_prefix("novpn-")
                        .or_else(|| s.strip_prefix(crate::apps::WRAPPER))
                })
                .and_then(id)
            {
                ids.push(uid)
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}
pub fn cleanup() -> io::Result<()> {
    for uid in pins()? {
        detach_pin(uid)?
    }
    for item in fs::read_dir(RUN)? {
        let f = item?;
        if f.file_name()
            .to_str()
            .is_some_and(|s| s.starts_with("mark-"))
        {
            unlink(f.path())?
        }
    }
    Ok(())
}
pub fn status() {
    println!("== socket mark (BPF)");
    for uid in pins().unwrap_or_default() {
        let dir = group(uid);
        let id = dir
            .metadata()
            .and_then(|s| socket_mark::status(&dir, s.ino(), &pin(uid)));
        match id {
            Ok(Some(value)) => println!("uid {uid}: attached (id {value})"),
            _ => println!("uid {uid}: missing"),
        }
    }
    println!("== Steam games (novpn-steam-watch)");
    for f in fs::read_dir(RUN).into_iter().flatten().flatten() {
        if f.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with("steam-"))
        {
            println!(
                "{}\n{}",
                f.file_name().to_string_lossy(),
                read(f.path()).unwrap_or_default()
            );
        }
    }
    println!(
        "BPF pins: {}",
        fs::read_dir("/sys/fs/bpf/nvsteam").map_or(0, |r| r.count())
    );
}
