//! Socket-activated, narrow torrent broker and unprivileged launcher.
//! The client sends no request payload. Only verified peer credentials are used.
use crate::{
    assignments::id,
    chromium::{self, Launch},
    config::{self, Config, Policy, UPLINK},
    euid, invalid,
    policy::Routes,
    read,
    rtnl::Netlink,
    socket_mark,
    support::{self, PollFd},
    uid, CORE,
};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{fs::MetadataExt, net::UnixStream, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use std::time::Duration;

const RESOLV: &str = "nameserver 1.1.1.1\nnameserver 1.0.0.1\noptions timeout:2 attempts:2\n";
const TLS_RESOLV: &str = "nameserver 127.0.0.56\noptions timeout:4 attempts:1\n";
pub const SYSTEM_RESOLV: &str =
    "# novpn-system-dns-v1\nnameserver 127.0.0.53\noptions timeout:4 attempts:1\n";
pub const PRIVATE_FILE: &str = "/run/novpn/resolv-direct";
pub const SYSTEM_FILE: &str = "/run/novpn/resolv-system";
fn resolv(secure: bool) -> &'static str {
    if secure {
        TLS_RESOLV
    } else {
        RESOLV
    }
}
const BWRAP: &str = "/usr/bin/bwrap";
const CLIENTS: [&str; 8] = [
    "qbittorrent",
    "qbittorrent-nox",
    "transmission-qt",
    "transmission-gtk",
    "ktorrent",
    "deluge",
    "deluge-gtk",
    "deluged",
];
unsafe extern "C" {
    fn if_nametoindex(name: *const std::ffi::c_char) -> u32;
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn memfd_create(name: *const std::ffi::c_char, flags: u32) -> i32;
}
pub fn scope(name: &str) -> bool {
    name.strip_prefix("novpn-torrent-")
        .and_then(|s| s.strip_suffix(".scope"))
        .is_some_and(|s| {
            s.len() == 16
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
}
pub(super) const BROWSER_SLICE: &str = "novpn.slice/novpn-torrent.slice";

fn allowed_name(name: &str) -> bool {
    scope(name)
        || name
            .strip_prefix("novpn-torrent.slice/")
            .and_then(chromium::unit_pid)
            .is_some()
}

fn peer_group(user: u32, pid: u32) -> io::Result<(PathBuf, u64)> {
    group_at(user, pid, Path::new("/proc"), Path::new("/sys/fs/cgroup"))
}
fn group_at(user: u32, pid: u32, proc_dir: &Path, cgroups: &Path) -> io::Result<(PathBuf, u64)> {
    if user == 0 || pid == 0 {
        return Err(invalid());
    }
    let task = proc_dir.join(pid.to_string());
    let owner = user.to_string();
    let status = fs::read_to_string(task.join("status"))?;
    let ids = status
        .lines()
        .find_map(|s| s.strip_prefix("Uid:"))
        .ok_or_else(invalid)?;
    if !ids.split_whitespace().eq([owner.as_str(); 4]) {
        return Err(io::Error::other("Владелец процесса изменился."));
    }
    let raw = fs::read_to_string(task.join("cgroup"))?;
    let prefix = format!("{}/novpn.slice", config::session(user));
    let name = raw
        .trim_end_matches('\n')
        .strip_prefix(&format!("0::/{prefix}/"))
        .filter(|s| allowed_name(s))
        .ok_or_else(|| io::Error::other("Нет отдельной группы NoVPN."))?;
    let parent = cgroups.join(prefix);
    if name.contains('/') && !fs::symlink_metadata(parent.join("novpn-torrent.slice"))?.is_dir() {
        return Err(invalid());
    }
    let dir = parent.join(name);
    let st = fs::symlink_metadata(&dir)?;
    let member = pid.to_string();
    if !st.is_dir()
        || !fs::read_to_string(dir.join("cgroup.procs"))?
            .lines()
            .any(|s| s == member)
    {
        return Err(io::Error::other("Состав группы изменился."));
    }
    Ok((dir, st.ino()))
}
fn index(dev: &str) -> io::Result<u32> {
    if !config::physical(dev) {
        return Err(invalid());
    }
    let name = CString::new(dev)?;
    // SAFETY: NUL-terminated validated interface name.
    match unsafe { if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::other("Выбранный адаптер недоступен.")),
        n => Ok(n),
    }
}
/// A socket may use the physical interface only after both DNS paths have been verified.
pub(crate) fn verified_uplink() -> io::Result<(Config, String, u32)> {
    let cfg = Config::load()?;
    if !cfg.bpf || Policy::saved()?.as_ref() != Some(&cfg.policy) {
        return Err(io::Error::other("Проверьте BPF и маршрутизацию NoVPN."));
    }
    let mut nl = Netlink::open()?;
    let name = read(UPLINK)?;
    let iface = Routes::snapshot(&mut nl, &cfg.policy, false)?.choose(Some(&name), "")?;
    let interface = index(&iface)?;
    for ip in [[1, 1, 1, 1], [1, 0, 0, 1]] {
        if !nl.direct(ip.into(), cfg.policy.mark, interface)? {
            return Err(io::Error::other("Нет прямого маршрута к DNS."));
        }
    }
    Ok((cfg, iface, interface))
}
fn restrict(user: u32, conn: &UnixStream) -> io::Result<String> {
    let pid = support::peer(conn, user)?;
    let (dir, ino) = peer_group(user, pid)?;
    if let Some(owner) = dir
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(chromium::unit_pid)
    {
        if owner != pid {
            return Err(invalid());
        }
    }
    let (cfg, iface, interface) = verified_uplink()?;
    if peer_group(user, pid)? != (dir.clone(), ino) {
        return Err(invalid());
    }
    socket_mark::restrict_device_dns(&dir, ino, cfg.policy.mark, interface, cfg.dns_tls)?;
    if peer_group(user, pid)? != (dir, ino) || index(&iface)? != interface || read(UPLINK)? != iface
    {
        return Err(io::Error::other("Группа или адаптер изменились."));
    }
    Ok(format!("OK {iface} {interface} {}\n", cfg.mark_text))
}
fn serve(user: u32) -> io::Result<()> {
    let listener = support::listener()?;
    let mut poll = [PollFd {
        fd: listener.as_raw_fd(),
        events: 1,
        revents: 0,
    }];
    while support::wait(&mut poll, Duration::from_millis(400))? {
        let (mut client, _) = listener.accept()?;
        client.set_write_timeout(Some(Duration::from_secs(1)))?;
        let msg = restrict(user, &client).unwrap_or_else(|e| {
            eprintln!("NoVPN torrent: {e}");
            "ERROR\n".into()
        });
        let _ = client.write_all(msg.as_bytes());
    }
    Ok(())
}
fn check_sockets(dev: &str, idx: &str, value: &str) -> io::Result<()> {
    let secure = Config::load()?.dns_tls;
    let number = id(idx).ok_or_else(invalid)?;
    if index(dev)? != number {
        return Err(invalid());
    }
    let mark = if let Some(h) = value.strip_prefix("0x") {
        u32::from_str_radix(h, 16).ok()
    } else {
        id(value)
    };
    let mark = mark.filter(|v| *v != 0).ok_or_else(invalid)?;
    for family in crate::policy::families() {
        let deferred = secure && family == crate::rtnl::V4;
        for kind in [1, 2] {
            // A UDP connect only selects a route; no datagram is submitted.
            if deferred && kind == 2 {
                for (peer, want) in [("127.0.0.56:53", "lo"), ("1.1.1.1:853", dev)] {
                    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
                    socket.connect(peer)?;
                    let mut b = [0u8; 32];
                    let mut len = b.len() as u32;
                    // SAFETY: kernel writes at most len bytes.
                    if unsafe {
                        support::getsockopt(
                            socket.as_raw_fd(),
                            1,
                            25,
                            b.as_mut_ptr().cast(),
                            &mut len,
                        )
                    } != 0
                        || b.split(|&v| v == 0).next() != Some(want.as_bytes())
                    {
                        return Err(io::Error::other(
                            "Не подтверждена привязка защищённого DNS.",
                        ));
                    }
                }
            }
            // SAFETY: Empty TCP or UDP probe, no traffic.
            let raw = unsafe { socket(family.into(), kind | 0x80000, 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let mut device = [0u8; 32];
            let mut actual = [0u8; 4];
            for (option, data) in [(25, device.as_mut_slice()), (36, actual.as_mut_slice())] {
                let mut len = data.len() as u32;
                // SAFETY: SO_BINDTODEVICE / SO_MARK with real buffer lengths.
                if unsafe {
                    support::getsockopt(
                        fd.as_raw_fd(),
                        1,
                        option,
                        data.as_mut_ptr().cast(),
                        &mut len,
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if (len == 0 && !(option == 25 && deferred))
                    || len > data.len() as u32
                    || (option == 36 && len != 4)
                {
                    return Err(invalid());
                }
            }
            if device.split(|&v| v == 0).next() != Some(if deferred { b"" } else { dev.as_bytes() })
                || u32::from_ne_bytes(actual) != mark
            {
                return Err(io::Error::other(
                    "Ядро не подтвердило привязку TCP и UDP к адаптеру.",
                ));
            }
        }
    }
    Ok(())
}
fn nss(content: &str) -> String {
    let mut text = String::new();
    for line in content.lines() {
        if line
            .trim_start()
            .strip_prefix("hosts")
            .is_some_and(|rest| rest.trim_start().starts_with(':'))
        {
            continue;
        }
        text.push_str(line);
        text.push('\n');
    }
    text.push_str("hosts: files dns\n");
    text
}
fn clean(cmd: &mut Command) {
    for (name, _) in std::env::vars_os() {
        let key = name.to_string_lossy();
        if key.to_ascii_lowercase().ends_with("_proxy")
            || matches!(
                key.as_ref(),
                "RES_OPTIONS"
                    | "LOCALDOMAIN"
                    | "HOSTALIASES"
                    | "SYSTEMD_NSS_RESOLVE_INTERFACE"
                    | "LD_PRELOAD"
                    | "LD_AUDIT"
            )
        {
            cmd.env_remove(name);
        }
    }
    cmd.env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/dev/null")
        .env("NOVPN_ROUTE", "direct")
        .env("NOVPN_DNS", "torrent");
}
fn check_running(executable: &OsStr) -> io::Result<()> {
    check_running_at(executable, Path::new("/proc"), Path::new("/sys/fs/cgroup"))
}
fn hydra(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["hydra", "hydralauncher", "hydra-launcher", "hydra-neo"]
        .iter()
        .any(|base| {
            name == *base
                || name.strip_suffix(".appimage").is_some_and(|stem| {
                    stem == *base
                        || stem
                            .strip_prefix(base)
                            .and_then(|s| s.strip_prefix(['-', '_']))
                            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
                })
        })
}
fn check_running_at(executable: &OsStr, proc_dir: &Path, cgroups: &Path) -> io::Result<()> {
    let Some(name) = Path::new(executable)
        .file_name()
        .and_then(OsStr::to_str)
        .filter(|n| n.is_ascii() && (CLIENTS.contains(n) || hydra(n)))
    else {
        return Ok(());
    };
    let is_hydra = hydra(name);
    let own = read(proc_dir.join("self/cgroup"))?;
    for entry in fs::read_dir(proc_dir)?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(id) else {
            continue;
        };
        if !entry.metadata().is_ok_and(|s| s.uid() == uid()) {
            continue;
        }
        let comm = read(entry.path().join("comm")).unwrap_or_default();
        if !comm.eq_ignore_ascii_case(&name[..name.len().min(15)])
            && !(is_hydra && hydra(&comm))
            && !(name.starts_with("deluge")
                && matches!(comm.as_str(), "deluge" | "deluge-gtk" | "deluged"))
        {
            continue;
        }
        if read(entry.path().join("cgroup"))? != own
            && group_at(uid(), pid, proc_dir, cgroups).is_err()
        {
            return Err(io::Error::other(
                "Закройте уже запущенный торрент-клиент, в том числе в трее.",
            ));
        }
    }
    Ok(())
}
fn protect() -> io::Result<[String; 3]> {
    peer_group(uid(), process::id())?;
    let socket = UnixStream::connect(format!("/run/novpn/torrent-{}.sock", uid()))?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut proof = String::new();
    socket.take(128).read_to_string(&mut proof)?;
    let fields = proof.split_whitespace().collect::<Vec<_>>();
    let ["OK", dev, idx, mark] = fields.as_slice() else {
        return Err(io::Error::other(
            "Не удалось защитить группу. Проверьте адаптер, BPF и службу NoVPN.",
        ));
    };
    check_sockets(dev, idx, mark)?;
    Ok([dev.to_string(), idx.to_string(), mark.to_string()])
}

fn mounts(strict: bool, resolv: &str) -> io::Result<(Command, Vec<File>)> {
    if !Path::new(BWRAP).is_file() {
        return Err(io::Error::other(
            "Установите bubblewrap для отдельного DNS.",
        ));
    }
    let mut cmd = Command::new(BWRAP);
    cmd.args(["--dev-bind", "/", "/"]);
    for dir in ["/run/systemd/resolve", "/run/nscd"] {
        if Path::new(dir).is_dir() {
            cmd.args(["--tmpfs", dir]);
        }
    }
    if strict && Path::new("/run/dbus/system_bus_socket").exists() {
        cmd.args(["--ro-bind", "/dev/null", "/run/dbus/system_bus_socket"]);
    }
    let original = fs::read_to_string("/etc/nsswitch.conf")?;
    let nsswitch = nss(&original);
    let mut files = Vec::new();
    for (file, data) in [
        ("/etc/nsswitch.conf", nsswitch.as_str()),
        ("/etc/resolv.conf", resolv),
    ] {
        // The parent already has an immutable NSS file. Binding over
        // bwrap's anonymous file again can fail on nested launches.
        if file == "/etc/nsswitch.conf"
            && original == nsswitch
            && (crate::dns_mode::inherited()
                || fs::read_to_string("/etc/resolv.conf").is_ok_and(|s| s == SYSTEM_RESOLV))
        {
            continue;
        }
        let path = fs::canonicalize(file)?;
        if !path.is_file() || !(path.starts_with("/run") || path.starts_with("/etc")) {
            return Err(invalid());
        }
        // A regular /etc/resolv.conf may already be a bind mount. The
        // next namespace needs a named backing file, not a deleted inode.
        // The root-owned runtime templates contain only loopback addresses.
        if file == "/etc/resolv.conf" && matches!(data, crate::dns_mode::PRIVATE | SYSTEM_RESOLV) {
            let source = if data == SYSTEM_RESOLV {
                SYSTEM_FILE
            } else {
                PRIVATE_FILE
            };
            let meta = fs::symlink_metadata(source)?;
            // Inside an existing user namespace, root's UID is unmapped.
            // Compare against the installed core and root runtime directory
            // in that same namespace. Never accept our own writable files.
            let owner = fs::metadata(CORE)?.uid();
            let dir = fs::symlink_metadata("/run/novpn")?;
            if !meta.is_file()
                || !dir.is_dir()
                || dir.mode() & 0o022 != 0
                || owner == crate::uid()
                || owner != dir.uid()
                || meta.uid() != owner
                || meta.mode() & 0o022 != 0
                || fs::read_to_string(source)? != data
            {
                return Err(invalid());
            }
            cmd.args(["--ro-bind", source]).arg(path);
            continue;
        }
        // SAFETY: only these two anonymous files cross exec for bwrap's
        // read-only DNS mounts. Neither target is written on the host.
        let fd = unsafe { memfd_create(c"novpn-dns".as_ptr(), 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut f = unsafe { File::from_raw_fd(fd) };
        f.write_all(data.as_bytes())?;
        f.rewind()?;
        cmd.arg("--ro-bind-data").arg(fd.to_string()).arg(path);
        files.push(f);
    }
    Ok((cmd, files))
}

pub fn mounted_dns(system: bool) -> io::Result<bool> {
    let expected = if system {
        SYSTEM_RESOLV
    } else {
        crate::dns_mode::PRIVATE
    };
    let hosts = fs::read_to_string("/etc/nsswitch.conf")?;
    Ok(fs::read_to_string("/etc/resolv.conf")? == expected && hosts == nss(&hosts))
}

/// Use a destination that cannot fall through to systemd-resolved on
/// mark loss. A ViaVPN child receives a separate read-only mount.
pub fn mount_dns(args: &[OsString], system: bool) -> io::Result<()> {
    if crate::uid() == 0 || crate::uid() != euid() || args.is_empty() {
        return Err(invalid());
    }
    let resolv = if system && crate::dns_mode::inherited() {
        SYSTEM_RESOLV
    } else if !system && Config::load()?.dns_tls {
        crate::dns_mode::PRIVATE
    } else {
        return Err(invalid());
    };
    let (mut cmd, _files) = mounts(false, resolv)?;
    cmd.env_remove("SYSTEMD_NSS_RESOLVE_INTERFACE")
        .env_remove("RES_OPTIONS")
        .env_remove("LOCALDOMAIN")
        .env_remove("HOSTALIASES");
    Err(cmd.arg("--").args(args).exec())
}
fn isolate(args: &[OsString], stage: &[&str], launch: &Launch) -> io::Result<()> {
    let (mut cmd, _files) = mounts(true, resolv(Config::load()?.dns_tls))?;
    clean(&mut cmd);
    launch.configure(&mut cmd);
    Err(cmd
        .args(["--", CORE, "torrent"])
        .args(stage)
        .args(args)
        .exec())
}
fn enter(args: &[OsString]) -> io::Result<()> {
    let program = args.first().ok_or_else(invalid)?;
    check_running(program)?;
    let [dev, idx, mark] = protect()?;
    isolate(args, &["checked", &dev, &idx, &mark], &Launch::Plain)
}

// bubblewrap forks before exec. Reserve the browser's real PID *inside*
// its DNS mount namespace. No application runs before the broker confirms
// the exact cgroup, socket marks and adapter in the final child.
fn browser_scope(id: &OsStr, args: &[OsString]) -> io::Result<()> {
    let id = id
        .to_str()
        .filter(|s| chromium::valid_id(s))
        .ok_or_else(invalid)?;
    if args.is_empty() {
        return Err(invalid());
    }
    check_dns()?;
    let mut cmd = crate::scope(args);
    Err(cmd
        .arg(chromium::unit(id))
        .args([
            "--slice=novpn-torrent.slice",
            "--description=NoVPN · Торренты",
            "--",
            CORE,
            "torrent",
            "browser-enter",
        ])
        .args(args)
        .exec())
}
fn check_dns() -> io::Result<()> {
    let nsswitch = fs::read_to_string("/etc/nsswitch.conf")?;
    if fs::read_to_string("/etc/resolv.conf")? != resolv(Config::load()?.dns_tls)
        || nss(&nsswitch) != nsswitch
    {
        return Err(io::Error::other("Изоляция DNS не подтверждена."));
    }
    Ok(())
}
fn launch(args: &[OsString]) -> io::Result<()> {
    if args.is_empty()
        || (args[0].as_encoded_bytes().starts_with(b"-") && args != [OsStr::new("--check")])
    {
        return Err(io::Error::other("Укажите торрент-клиент."));
    }
    let launch = Launch::for_args(args)?;
    if let Launch::Browser(id) = &launch {
        check_running(&args[0])?;
        return isolate(args, &["browser-scope", id], &launch);
    }
    let mut nonce = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let mut cmd = crate::scope(args);
    launch.configure(&mut cmd);
    Err(cmd
        .arg(format!(
            "--unit=novpn-torrent-{:016x}",
            u64::from_ne_bytes(nonce)
        ))
        .args([
            "--slice=novpn.slice",
            "--description=NoVPN · Торренты",
            "--",
            CORE,
            "torrent",
            "enter",
        ])
        .args(args)
        .exec())
}
pub fn run(args: &[OsString]) -> io::Result<()> {
    let (action, rest) = args.split_first().ok_or_else(invalid)?;
    if action == "serve" && rest.len() == 1 {
        return serve(rest[0].to_str().and_then(id).ok_or_else(invalid)?);
    }
    if uid() == 0 || uid() != euid() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    match (action.to_str(), rest) {
        (Some("launch"), args) => launch(args),
        (Some("enter"), args) => enter(args),
        (Some("browser-scope"), [id, args @ ..]) => browser_scope(id, args),
        (Some("browser-enter"), [exe, tail @ ..]) => {
            check_dns()?;
            check_running(exe)?;
            protect()?;
            check_dns()?;
            check_running(exe)?;
            crate::browsers::strict();
            Err(Command::new(exe).args(tail).exec())
        }
        (Some("checked"), [dev, idx, mark, exe, tail @ ..]) => {
            peer_group(uid(), process::id())?;
            let device = dev.to_str().ok_or_else(invalid)?;
            check_sockets(
                device,
                idx.to_str().ok_or_else(invalid)?,
                mark.to_str().ok_or_else(invalid)?,
            )?;
            check_dns()?;
            if exe == "--check" && tail.is_empty() {
                let label = if Config::load()?.dns_tls {
                    "DNS over TLS, проверка сервера не выполнялась"
                } else {
                    "DNS 1.1.1.1, 1.0.0.1"
                };
                println!("Привязка TCP и UDP подтверждена. Адаптер {device}. {label}. Пакеты не отправлялись.");
                return Ok(());
            }
            check_running(exe)?;
            if Launch::for_args(&rest[3..]).is_ok_and(|launch| launch != Launch::Plain) {
                crate::browsers::strict();
            }
            Err(Command::new(exe).args(tail).exec())
        }
        _ => Err(invalid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_user_membership_and_single_instance() {
        let user = uid();
        if user == 0 {
            return;
        }
        let base = std::env::temp_dir().join(format!("novpn-torrent-test-{}", process::id()));
        fs::create_dir(&base).unwrap();
        let proc = base.join("proc");
        let task = proc.join("421");
        fs::create_dir_all(&task).unwrap();
        let relative = format!(
            "{}/novpn.slice/novpn-torrent-abcdef0123456789.scope",
            config::session(user)
        );
        let folder = base.join(&relative);
        fs::create_dir_all(&folder).unwrap();
        let member = folder.join("cgroup.procs");
        let cgroup = task.join("cgroup");
        fs::write(
            task.join("status"),
            format!("Uid:\t{user}\t{user}\t{user}\t{user}\n"),
        )
        .unwrap();
        fs::write(&member, "421\n").unwrap();
        fs::write(&cgroup, format!("0::/{relative}\n")).unwrap();
        let group = |u| group_at(u, 421, &proc, &base);
        assert_eq!(
            group(user).unwrap(),
            (folder.clone(), folder.metadata().unwrap().ino())
        );
        assert!(group(0).is_err() && group(user + 1).is_err());
        fs::write(&member, "4210\n").unwrap();
        assert!(group(user).is_err());
        fs::write(&member, "421\n").unwrap();
        fs::write(task.join("comm"), "qbittorrent\n").unwrap();
        fs::create_dir(proc.join("self")).unwrap();
        fs::write(proc.join("self/cgroup"), "0::/different\n").unwrap();
        let check = |exe: &str| check_running_at(exe.as_ref(), &proc, &base);
        check("qbittorrent").unwrap();
        for bad in [
            "app.slice/other.scope".into(),
            format!("{relative}/child"),
            relative.replace("torrent", "other"),
            relative.replace("abcdef", "../../"),
            format!("{relative} "),
        ] {
            fs::write(&cgroup, format!("0::/{bad}\n")).unwrap();
            assert!(group(user).is_err());
            assert!(check("/usr/bin/qbittorrent").is_err());
            check("transmission-qt").unwrap();
        }
        for running in [
            "hydra",
            "Hydra",
            "hydralauncher",
            "hydra-launcher",
            "hydra-neo",
        ] {
            fs::write(task.join("comm"), running).unwrap();
            for exe in [
                "/opt/hydra/hydra",
                "hydra-launcher",
                "hydralauncher-4.4.3.AppImage",
                "Hydra-Neo-5.0-x86_64.AppImage",
            ] {
                assert!(check(exe).is_err());
            }
            check("hydraulic").unwrap();
            check("qbittorrent").unwrap();
        }
        fs::write(task.join("comm"), "hydralauncher-4").unwrap();
        assert!(check("hydralauncher-4.4.3.AppImage").is_err());
        fs::remove_dir_all(&base).unwrap();
    }
    #[test]
    fn only_a_dedicated_browser_slice_is_accepted() {
        assert!(allowed_name(
            "novpn-torrent.slice/app-org.chromium.Chromium-42.scope"
        ));
        for bad in [
            "app-org.chromium.Chromium-42.scope",
            "novpn-systemdns.slice/app-org.chromium.Chromium-42.scope",
            "novpn-torrent.slice/novpn-1.scope",
            "novpn-torrent.slice/../app-org.example-4.scope",
            "novpn-torrent.slice/app-A-1.scope/other",
            "novpn-torrent.slice/app-foo-0.scope",
            "novpn-torrent.slice/app-steam-app123-1.scope",
        ] {
            assert!(!allowed_name(bad), "{bad}");
        }
    }

    #[test]
    fn no_foreign_interface_or_unverified_guard() {
        for value in ["wg0", "tun0", "lo", "a/b", ""] {
            assert!(check_sockets(value, "7", "0x2024").is_err())
        }
        assert!(!RESOLV.contains("127."));
        let mut cmd = Command::new("client");
        clean(&mut cmd);
        assert!(cmd
            .get_envs()
            .any(|(n, v)| n == "NOVPN_DNS" && v == Some(OsStr::new("torrent"))));
        assert!(cmd
            .get_envs()
            .any(|(n, v)| n == "DBUS_SYSTEM_BUS_ADDRESS"
                && v == Some(OsStr::new("unix:path=/dev/null"))));
    }
    #[test]
    fn nss_and_scope() {
        let v = nss("hosts: resolve files dns\n passwd: files\n hosts : mdns\n");
        assert_eq!(v, " passwd: files\nhosts: files dns\n");
        assert_eq!(nss(&v), v);
        assert!(scope("novpn-torrent-fabcde0123456789.scope"));
        for bad in [
            "../novpn-torrent-fabcde0123456789.scope",
            "novpn-torrent-fabcde012345678Z.scope",
            "novpn-1.scope",
        ] {
            assert!(!scope(bad))
        }
    }
}
