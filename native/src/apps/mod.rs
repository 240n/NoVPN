//! A registered user gets a per-login controller. Instrumentation and explicit
//! test routes require the two independent markers of the old offline bench.
mod asm;
mod btf;
mod control;
pub(crate) use control::{client, managed_steam};
mod dataplane;
mod desktop;
mod hooks;
mod linux;
mod preferred;
mod proton;
mod resolver;
mod runtime;
mod split;
mod steam_tools;
mod strict;
pub(crate) use strict::bind::{prepare_wrapper, retire_wrapper, wrapper_path, WRAPPER};
pub(crate) use strict::wrapper::wrapper_dns;
mod updates;

use crate::{assignments::id, config, invalid, support, torrent};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt},
        },
    },
    path::{Path, PathBuf},
};

const DIRECT: i32 = 1;
const VIA: i32 = 2;
const STRICT: i32 = 3;
// Mode 1 of the desktop editor keeps the normal direct DNS route. Manual
// file rules from 2.4 retain DIRECT and their existing system resolver.
const ROUTED: i32 = 9;
const PATH_CAP: usize = 256;
const MAX_RULES: usize = 512;
// nv_witness exists only in timing experiments and must not be required
// to verify live profiles on an ordinary installation.
const BASIC: &[&str] = &["nv_launch", "nv_fork", "nv_create"];
const STRICT_PINS: &[&str] = &[
    "local",
    "nv_bind4",
    "nv_bind6",
    "nv_connect4",
    "nv_send4",
    "nv_recv4",
    "nv_peer4",
    "nv_connect6",
    "nv_send6",
    "nv_unix_stream",
    "nv_unix_dgram",
    "nv_options",
    "nv_ingress",
    "nv_egress",
    "nv_use",
    "nv_dial",
];
const MAPS: &[&str] = &[
    "index", "tunnel", "device", "tasks", "sockets", "book_a", "book_b", "group",
];

fn rules(text: &str) -> io::Result<BTreeMap<PathBuf, i32>> {
    if text.len() > 256 * 1024 {
        return Err(invalid());
    }
    let mut result = BTreeMap::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (mode, path) = line.split_once('\t').ok_or_else(invalid)?;
        let mode = match mode {
            "direct" => DIRECT,
            "via" => VIA,
            "strict" => STRICT,
            "routed" => ROUTED,
            _ => return Err(invalid()),
        };
        if !Path::new(path).is_absolute() || path.chars().any(|c| c.is_control()) {
            return Err(invalid());
        }
        let path = fs::canonicalize(path)?;
        control::eligible(control::exact(path.to_str().ok_or_else(invalid)?)?)?;
        let m = path.metadata()?;
        if !m.is_file()
            || m.mode() & 0o111 == 0
            || m.mode() & 0o6000 != 0
            || path.as_os_str().as_bytes().len() >= PATH_CAP
        {
            return Err(io::Error::other(
                "Нужен обычный исполняемый файл без setuid/setgid, путь до 255 байт.",
            ));
        }
        if result.insert(path, mode).is_some() || result.len() > MAX_RULES {
            return Err(invalid());
        }
    }
    Ok(result)
}
fn source(uid: u32) -> io::Result<String> {
    let dir = Path::new("/etc/novpn-apps");
    let file = dir.join(format!("{uid}.rules"));
    let trusted = |meta: &fs::Metadata| meta.uid() == 0 && meta.mode() & 0o022 == 0;
    let d = dir.symlink_metadata()?;
    let f = file.symlink_metadata()?;
    if !d.is_dir()
        || !trusted(&d)
        || !f.is_file()
        || !trusted(&f)
        || f.nlink() != 1
        || f.len() > 256 * 1024
    {
        return Err(invalid());
    }
    fs::read_to_string(file)
}
fn compile(uid: u32, restore: bool) -> io::Result<OwnedFd> {
    let base = source(uid)?;
    if restore {
        if let Some(fd) = control::saved(uid, &base)? {
            return Ok(fd);
        }
    }
    build(&rules(&base)?)
}
fn build(rules: &BTreeMap<PathBuf, i32>) -> io::Result<OwnedFd> {
    if rules.len() > MAX_RULES {
        return Err(invalid());
    }
    let fd = linux::map(
        "nv_paths",
        11,
        (PATH_CAP + 4) as u32,
        4,
        MAX_RULES as u32,
        1,
    )?;
    for (path, mode) in rules {
        let bytes = path.as_os_str().as_bytes();
        let mut key = [0u8; PATH_CAP + 4];
        // The terminating zero is part of the match. '/app' never matches
        // '/app-helper', including when the executable is replaced in place.
        key[..4].copy_from_slice(&(((bytes.len() + 1) * 8) as u32).to_ne_bytes());
        key[4..4 + bytes.len()].copy_from_slice(bytes);
        linux::update(&fd, &key, &mode.to_ne_bytes())?;
    }
    Ok(fd)
}
fn group(uid: u32) -> PathBuf {
    PathBuf::from(format!("/sys/fs/cgroup/user.slice/user-{uid}.slice"))
}
/// Keep the active and staging pins separate. A failed worker cannot
/// leave the editor's visible rules out of sync with the live BPF slot.
fn current(dir: &Path, index: &OwnedFd) -> io::Result<Option<(&'static str, OwnedFd)>> {
    let id = match linux::lookup(index, &0u32.to_ne_bytes()) {
        Ok(value) => u32::from_ne_bytes(value),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for name in ["book_a", "book_b"] {
        match linux::get(&dir.join(name)) {
            Ok(fd) if linux::map_id(&fd)? == id => return Ok(Some((name, fd))),
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("Активная карта правил не найдена."))
}
fn strict_attached(dir: &Path) -> io::Result<bool> {
    let active = dir.join(STRICT_PINS[0]).try_exists()?;
    for pin in &STRICT_PINS[1..] {
        if dir.join(pin).try_exists()? != active {
            return Err(io::Error::other(
                "Не все фильтры активны. Строгий режим не включён.",
            ));
        }
    }
    Ok(active)
}
/// Only arm packet and resolver hooks when a strict rule is requested.
/// Keep them until logout: removing a rule must not weaken a running client.
fn ensure_guards(dir: &Path, uid: u32, index: &OwnedFd) -> io::Result<()> {
    if strict_attached(dir)? {
        return Ok(());
    }
    let kernel = btf::Kernel::running()?;
    let group = group(uid);
    let group = File::open(group)?;
    let group_id = group.metadata()?.ino();
    let live = linux::get(&dir.join("group"))?;
    if linux::lookup::<8>(&live, &0u32.to_ne_bytes())? != group_id.to_ne_bytes() {
        return Err(invalid());
    }
    let tasks = linux::get(&dir.join("tasks"))?;
    let sockets = linux::get(&dir.join("sockets"))?;
    let device = linux::get(&dir.join("device"))?;
    // During boot a strict profile is still enforced without a verified
    // uplink. An all-zero ifindex explicitly refuses strict socket creation.
    let active = live_route()?;
    if linux::lookup::<8>(&device, &0u32.to_ne_bytes())? != active {
        return Err(invalid());
    }
    let local = strict::bind::index(uplink(active))?;
    let steam = linux::get(&dir.join("steam"))?;
    let protections = hooks::Hooks {
        tunnel: &linux::get(&dir.join("tunnel"))?,
        steam: &steam,
        btf: &kernel,
        group: &group,
        group_id,
        user: uid,
        tasks: &tasks,
        rules: index,
        device: &device,
        sockets: &sockets,
        measure: false,
    }
    .protections(&local)?;
    let mut created = vec![dir.join("local")];
    linux::pin(&local, &created[0])?;
    for program in protections {
        let path = dir.join(program.name);
        if let Err(e) = program.link().and_then(|fd| linux::pin(&fd, &path)) {
            for p in created {
                support::unlink(p)?;
            }
            return Err(e);
        }
        created.push(path);
    }
    // nv_egress now checks both classes. Retire a split-only program
    // after the combined guard is live, never leaving a protection gap.
    support::unlink(dir.join("nv_split"))?;
    support::unlink(dir.join("nv_split_ipc"))?;
    Ok(())
}
fn publish(uid: u32, dir: &Path, index: &OwnedFd, rules: &OwnedFd) -> io::Result<()> {
    let rows = linux::entries::<{ PATH_CAP + 4 }>(rules, MAX_RULES)?;
    if rows.iter().any(|(_, mode)| *mode == STRICT as u32) {
        ensure_guards(dir, uid, index)?;
    }
    if rows.iter().any(|(_, mode)| *mode == ROUTED as u32) {
        let link = dir.join("nv_direct_dns");
        if !link.exists() {
            let tasks = linux::get(&dir.join("tasks"))?;
            let btf = btf::Kernel::running()?;
            let group = File::open(group(uid))?;
            let prog = hooks::Hooks {
                btf: &btf,
                tasks: &tasks,
                sockets: &linux::get(&dir.join("sockets"))?,
                steam: &linux::get(&dir.join("steam"))?,
                tunnel: &linux::get(&dir.join("tunnel"))?,
                rules: index,
                device: &linux::get(&dir.join("device"))?,
                group: &group,
                group_id: group.metadata()?.ino(),
                user: uid,
                measure: false,
            }
            .direct_dns()?;
            linux::pin(&prog.link()?, &link)?;
        }
    }
    if split::active(dir)? {
        split::Profile::parse(&split::stored(uid)?)?.check(&control::active(rules)?)?;
    }
    let old = current(dir, index)?;
    let next = if matches!(old, Some(("book_a", _))) {
        "book_b"
    } else {
        "book_a"
    };
    let path = dir.join(next);
    support::unlink(&path)?;
    linux::pin(rules, &path)?;
    if let Err(e) = linux::update(index, &0u32.to_ne_bytes(), &rules.as_raw_fd().to_ne_bytes()) {
        let _ = support::unlink(&path);
        return Err(e);
    }
    if let Some((name, _)) = old {
        let _ = support::unlink(dir.join(name));
    }
    Ok(())
}
fn detach(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    dataplane::cleanup(dir)?;
    for name in BASIC
        .iter()
        .chain(["nv_witness", "nv_direct_dns"].iter())
        .chain(STRICT_PINS)
        .chain(split::FILES)
        .chain(MAPS)
    {
        support::unlink(dir.join(name))?;
    }
    fs::remove_dir(dir)
}
fn bpf_lsm() -> io::Result<bool> {
    Ok(crate::read("/sys/kernel/security/lsm")?
        .split(',')
        .any(|name| name == "bpf"))
}
fn arm(uid: u32, dir: &Path, measure: bool) -> io::Result<()> {
    if !bpf_lsm()? {
        return Err(io::Error::other(
            "BPF LSM не активен. Правила по файлу не подключены.",
        ));
    }
    let btf = btf::Kernel::running()?;
    let group = File::open(group(uid))?;
    let group_id = group.metadata()?.ino();
    let identity = linux::map("nv_user", 2, 4, 8, 1, 0)?;
    linux::update(&identity, &0u32.to_ne_bytes(), &group_id.to_ne_bytes())?;
    let initial = live_route()?;
    let rules = compile(uid, true)?;
    let index = linux::rule_index(&rules)?;
    let device = linux::map("nv_device", 2, 4, 8, 1, 1 << 10)?;
    linux::replace_route(&device, initial)?;
    let types = linux::types()?;
    let tasks = linux::storage(&types, false)?;
    let sockets = linux::storage(&types, true)?;
    let steam = split::index()?;
    let tunnel = linux::map("nv_tunnel", 2, 4, 4, 2, 0)?;
    let programs = hooks::Hooks {
        tunnel: &tunnel,
        steam: &steam,
        btf: &btf,
        tasks: &tasks,
        sockets: &sockets,
        rules: &index,
        device: &device,
        group: &group,
        group_id,
        user: uid,
        measure,
    }
    .all()?;
    // Verify everything before attaching anything. The index is empty until
    // all links are pinned, the cgroup still matches and the route is valid.
    fs::DirBuilder::new().mode(0o700).create(dir)?;
    let result = (|| {
        for (name, fd) in [
            ("index", &index),
            ("tasks", &tasks),
            ("device", &device),
            ("sockets", &sockets),
            ("group", &identity),
            ("steam", &steam),
            ("tunnel", &tunnel),
        ] {
            linux::pin(fd, &dir.join(name))?;
        }
        for prog in programs {
            linux::pin(&prog.link()?, &dir.join(prog.name))?;
        }
        if self::group(uid).metadata()?.ino() != group_id || live_route()? != initial {
            return Err(invalid());
        }
        publish(uid, dir, &index, &rules)?;
        let saved = split::stored(uid)?;
        if saved != split::OFF {
            split::publish(uid, dir, &saved, true)?;
        }
        Ok(())
    })();
    if result.is_err() {
        detach(dir)?
    }
    result
}

// Linux interface indices are positive signed ints. Keep the DNS policy in
// the spare bit so an event can publish the device, policy and mark together.
// Zero is always offline. Never tag the loopback interface as an uplink.
fn route(device: u32, mark: u32, secure: bool) -> [u8; 8] {
    let index = match device {
        2..=0x7fff_ffff => device | ((secure as u32) << 31),
        _ => 0,
    };
    ((index as u64) | ((mark as u64) << 32)).to_le_bytes()
}
fn live_route() -> io::Result<[u8; 8]> {
    // A special VPN exception for the DNS provider must disable strict
    // sockets only. Ordinary direct apps keep their system resolver.
    let cfg = config::Config::load()?;
    if !cfg.bpf || config::Policy::saved()?.as_ref() != Some(&cfg.policy) {
        return Err(invalid());
    }
    let dev = match torrent::verified_uplink() {
        Ok((checked, _, idx)) if checked.policy == cfg.policy => idx,
        _ => 0,
    };
    Ok(route(dev, cfg.policy.mark, cfg.dns_tls))
}
fn uplink(route: [u8; 8]) -> u32 {
    u64::from_le_bytes(route) as u32 & i32::MAX as u32
}
/// Called by existing network events only. No timer, polling or new daemon.
/// On loss, refuse new connections rather than reusing a stale ifindex.
pub(crate) fn network(online: bool) -> io::Result<()> {
    if !lab()? && (!runtime::installed() || !Path::new("/sys/fs/bpf").is_dir()) {
        return Ok(());
    }
    let mut latest = None;
    let mut current_route = || {
        *latest.get_or_insert_with(|| {
            if online {
                if let Ok(live) = live_route() {
                    return live;
                }
            }
            route(0, 0, false)
        })
    };
    let mut locals = strict::bind::Refresh::default();
    let mut problem = Ok(());
    for item in fs::read_dir("/sys/fs/bpf")? {
        let item = item?;
        if let Some(uid) = item
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix(WRAPPER))
            .and_then(id)
        {
            let refresh = strict::bind::active_wrapper(uid).and_then(|map| match map {
                Some(local) => locals.replace(&local, uplink(current_route())),
                None => Ok(()),
            });
            problem = problem.and(refresh);
            continue;
        }
        let Some(uid) = item
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix("novpn_apps_"))
            .and_then(id)
        else {
            continue;
        };
        if !item.file_type()?.is_dir() {
            continue;
        }
        let _lock = lock(uid)?;
        if !item.path().join("nv_launch").exists() {
            continue;
        }
        preferred::prune(uid, online);
        let mut update = current_route();
        let fd = linux::get(&item.path().join("device"))?;
        // A missing hook or address map must not leave the old uplink
        // available to strict sockets. Continue refreshing the other users.
        if online {
            let refresh = strict_attached(&item.path()).and_then(|active| {
                if active {
                    let local = linux::get(&item.path().join("local"))?;
                    locals.replace(&local, uplink(update))?;
                }
                Ok(())
            });
            if refresh.is_err() {
                update[..4].fill(0);
                problem = problem.and(refresh);
            }
        }
        if linux::lookup::<8>(&fd, &0u32.to_ne_bytes())? != update {
            linux::replace_route(&fd, update)?;
        }
        let dir = item.path();
        if online && split::active(&dir)? && !dataplane::initialized(&dir)? {
            // A missing VPN must not prevent the independent direct
            // and torrent policies from starting or retrying on events.
            let _ = dataplane::ready(uid, &dir);
        } else {
            dataplane::changed(uid, &dir, online)?;
        }
    }
    problem
}
fn lab() -> io::Result<bool> {
    Ok(Path::new("/novpn-lab").is_file()
        && fs::read_to_string("/proc/cmdline")?
            .split_ascii_whitespace()
            .any(|s| s == "novpn.lab=1"))
}
fn lock(uid: u32) -> io::Result<File> {
    support::lock(&format!("{}/apps-{uid}.lock", config::RUN), true)
}
pub fn run(args: &[&str]) -> io::Result<()> {
    if args == ["check"] {
        use std::io::Read;
        let mut text = String::new();
        io::stdin().take(256 * 1024 + 1).read_to_string(&mut text)?;
        for (path, mode) in rules(&text)? {
            println!("{mode}\t{}", path.display())
        }
        return Ok(());
    }
    let bench = lab()?;
    if !bench && !runtime::installed() {
        return Err(io::Error::other(
            "Нужен установленный системный компонент NoVPN.",
        ));
    }
    if let ["resolver-child", vpn] = args {
        if !bench && (crate::uid() != 65534 || crate::euid() != 65534) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return resolver::child(vpn);
    }
    support::root()?;
    let uid = args
        .get(1)
        .and_then(|v| id(v))
        .filter(|n| *n != 0)
        .ok_or_else(invalid)?;
    let dir = PathBuf::from(format!("/sys/fs/bpf/novpn_apps_{uid}"));
    if !bench {
        runtime::authorize(uid, args)?;
        // Unsupported kernels keep traditional NoVPN operational. The editor
        // socket can still report the reason without accepting policy changes.
        if matches!(args, ["resume", _]) && !runtime::supported() {
            eprintln!("Нет BPF LSM, BTF, bpffs или cgroup v2. Автоматический режим недоступен.");
            return Ok(());
        }
    }
    if matches!(args, ["serve", _]) {
        return control::serve(uid, &dir);
    }
    if matches!(args, ["resolve", _]) {
        return resolver::run(uid);
    }
    let _lock = lock(uid)?;
    match args {
        ["prepare", _, vpn] => dataplane::prepare(uid, &dir, vpn),
        ["restore", _] => split::publish(uid, &dir, &split::stored(uid)?, true).map(|_| ()),
        ["arm", _] => arm(uid, &dir, false),
        ["measure", _] => arm(uid, &dir, true),
        ["reload", _] => {
            publish(
                uid,
                &dir,
                &linux::get(&dir.join("index"))?,
                &compile(uid, false)?,
            )?;
            support::unlink(control::book_path(uid))
        }
        ["resume", _] if dir.join("nv_launch").exists() => {
            if !["nv_fork", "nv_create", "index", "group", "steam"]
                .iter()
                .all(|n| dir.join(n).exists())
            {
                return Err(invalid());
            }
            if linux::lookup::<8>(&linux::get(&dir.join("group"))?, &0u32.to_ne_bytes())?
                != group(uid).metadata()?.ino().to_ne_bytes()
            {
                // A logout can remove the slice while pinned links remain.
                // Never reuse links to a previous cgroup incarnation.
                detach(&dir)?;
                return arm(uid, &dir, false);
            }
            strict_attached(&dir)?;
            split::publish(uid, &dir, &split::stored(uid)?, true).map(|_| ())
        }
        ["resume", _] => arm(uid, &dir, false),
        ["disarm", _] => {
            preferred::clear(uid)?;
            detach(&dir)
        }
        ["sample", _, pid] => {
            let pid = id(pid).ok_or_else(invalid)?;
            let info = linux::task(&linux::get(&dir.join("tasks"))?, pid)?;
            let field = |at| u64::from_ne_bytes(info[at..at + 8].try_into().unwrap());
            println!("{} {} {}", field(0) as u32, field(8), field(16));
            Ok(())
        }
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_route_is_atomic_and_never_opens_a_missing_link() {
        for invalid in [0, 1, 0x8000_0000, u32::MAX] {
            assert_eq!(route(invalid, 42, true), route(0, 42, false));
            assert_eq!(uplink(route(invalid, 42, true)), 0);
        }
        for dev in [2, 37, 0x7fff_ffff] {
            for tls in [false, true] {
                let word = u64::from_le_bytes(route(dev, 0xf000_2024, tls));
                assert_eq!(uplink(word.to_le_bytes()), dev);
                assert_eq!(word >> 32, 0xf000_2024);
                assert_eq!(word as u32 & i32::MAX as u32, dev);
                assert_eq!((word as i32).is_negative(), tls);
            }
        }
    }
    #[test]
    fn exact_files_only() {
        let exe = std::env::current_exe().unwrap();
        let ok = format!("direct\t{}\n", exe.display());
        assert_eq!(rules(&ok).unwrap()[&exe], DIRECT);
        for bad in [
            "direct\tbash",
            "direct\t/",
            "direct\t/does-not-exist",
            "unknown\t/bin/sh",
            "direct\t/bin/sh\t",
        ] {
            assert!(rules(bad).is_err())
        }
        assert!(rules(&ok.repeat(2)).is_err());
    }
}
