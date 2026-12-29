//! Unprivileged, one-shot Steam launch check. It never writes SO_MARK, loads
//! BPF or sends traffic. exec keeps the launcher's PID, environment and group.
mod assignments;
mod dns_mode;
mod launch;
mod steam;
mod via;

use std::env;
use std::ffi::{c_int, OsStr, OsString};
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{self, Command};
use std::thread;
use std::time::{Duration, Instant};

const AF_INET: c_int = 2;
const AF_INET6: c_int = 10;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0x80000;
const SOL_SOCKET: c_int = 1;
const SO_MARK: c_int = 36;
const DEADLINE: Duration = Duration::from_millis(1500);

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, path: *const std::ffi::c_char, mask: u32) -> c_int;
    fn poll(fds: *mut PollFd, count: usize, timeout: c_int) -> c_int;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut u32, length: *mut u32)
        -> c_int;
}

fn read_mark(family: c_int, kind: c_int) -> io::Result<Option<u32>> {
    // SAFETY: socket returns a new file descriptor or -1. Own it immediately.
    let fd = unsafe { socket(family, kind | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        // An IPv4-only kernel can legitimately have no IPv6 family.
        if family == AF_INET6 && matches!(error.raw_os_error(), Some(97 | 93)) {
            return Ok(None);
        }
        return Err(error);
    }
    // SAFETY: sole owner of the newly created socket.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: value and length are live 32-bit Linux SO_MARK/socklen_t buffers.
    if unsafe {
        getsockopt(
            socket.as_raw_fd(),
            SOL_SOCKET,
            SO_MARK,
            &mut value,
            &mut size,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if size != size_of::<u32>() as u32 {
        return Err(io::Error::other("unexpected SO_MARK size"));
    }
    Ok(Some(value))
}

fn matches_mark(expected: u32) -> io::Result<bool> {
    for family in [AF_INET, AF_INET6] {
        for kind in [SOCK_STREAM, SOCK_DGRAM] {
            if read_mark(family, kind)?.is_some_and(|mark| mark != expected) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn direct_group(raw: &[u8]) -> io::Result<bool> {
    let path = raw
        .split(|&v| v == b'\n')
        .find_map(|line| line.strip_prefix(b"0::/"))
        .ok_or_else(|| io::Error::other("missing cgroup v2"))?;
    Ok(path
        .split(|&v| v == b'/')
        .any(|part| part == b"novpn.slice"))
}

// An atomic state rename is only a wake-up hint. The launch decision never
// trusts state file contents or names. A restricted runtime may hide /run,
// so use bounded backoff if we cannot receive notifications there.
fn state_events() -> Option<fs::File> {
    const IN_MOVED_TO: u32 = 0x80;
    const IN_ONLYDIR: u32 = 0x01000000;
    const NONBLOCK: c_int = 0x800;
    // SAFETY: fd is uniquely owned immediately after success. Both names
    // are static, NUL-terminated strings. No pointer outlives the syscall.
    unsafe {
        let fd = inotify_init1(SOCK_CLOEXEC | NONBLOCK);
        if fd < 0 {
            return None;
        }
        let file = fs::File::from_raw_fd(fd);
        for name in [c"/run/host/run/novpn", c"/run/novpn"] {
            if inotify_add_watch(fd, name.as_ptr(), IN_MOVED_TO | IN_ONLYDIR) >= 0 {
                return Some(file);
            }
        }
        None
    }
}

fn ready(expected: u32) -> io::Result<()> {
    // Already in the right group: no timer, filesystem polling or IPC.
    if matches_mark(expected)? {
        return Ok(());
    }
    let start = Instant::now();
    // In a fresh Steam unit the observer usually finishes during one short
    // sleep. Avoid setting up and tearing down a watch on that path. Slow
    // launches still get the event wakeup and the same absolute deadline.
    thread::sleep(Duration::from_micros(1350));
    if matches_mark(expected)? {
        return Ok(());
    }
    let mut events = state_events();
    let mut wakeups = 0;
    let mut delay = if events.is_some() { 20u64 } else { 1 };
    // Reprobe after arming the watch to close the check/subscribe race.
    while !matches_mark(expected)? {
        let remaining = DEADLINE.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut,
            "direct socket mark unavailable, launch cancelled. Check novpn-mark and novpn-steam"));
        }
        let pause = Duration::from_millis(delay).min(remaining);
        if let Some(file) = &mut events {
            let mut item = PollFd {
                fd: file.as_raw_fd(),
                events: 1,
                revents: 0,
            };
            // SAFETY: item is a live Linux pollfd for the duration of poll.
            let n = unsafe { poll(&mut item, 1, pause.as_millis().max(1) as c_int) };
            if n != 0 {
                wakeups += 1;
                // Limit wakeups even if another writer is very active.
                if n < 0 || wakeups >= 8 || file.read(&mut [0u8; 4096]).map_or(true, |n| n == 0) {
                    events = None;
                    delay = 1;
                }
            }
        } else {
            thread::sleep(pause);
        }
        delay = (delay * 2).min(32);
    }
    Ok(())
}

fn target(arg: &OsStr) -> io::Result<u32> {
    if arg == "vpn" {
        return Ok(0);
    }
    let s = arg.to_str().unwrap_or("");
    let n = if let Some(hex) = s.strip_prefix("0x") {
        u32::from_str_radix(hex, 16)
    } else {
        s.parse::<u32>()
    };
    n.ok()
        .filter(|v| *v != 0)
        .ok_or_else(|| io::Error::other("invalid NOVPN_MARK"))
}

fn launch() -> io::Result<()> {
    let mut a: Vec<OsString> = env::args_os().collect();
    if let [helper, action, rest @ ..] = a.as_slice() {
        if action == "--steam" {
            // A bridge left in a launcher's environment must never force
            // an already classified Steam client into the direct-only
            // legacy handshake. Keep the original argument bytes intact.
            if env::var_os("NOVPN_ROUTE").as_deref() == Some(OsStr::new("direct"))
                && read_mark(AF_INET, SOCK_DGRAM)? == Some(0x4a420004)
            {
                let mut shell = Command::new("/bin/sh");
                if rest.len() == 1 {
                    shell.arg("-c");
                }
                for key in [
                    "NOVPN_ROUTE",
                    "NOVPN_DNS",
                    "NOVPN_STEAM_CLIENT",
                    "SYSTEMD_NSS_RESOLVE_INTERFACE",
                ] {
                    shell.env_remove(key);
                }
                return Err(shell.args(rest).exec());
            }
            a = steam::prepare(
                helper,
                rest,
                &["/run/host/etc/novpn.conf", "/etc/novpn.conf"],
                &["/run/host/run/novpn/iface", "/run/novpn/iface"],
            )?;
        }
    }
    if a.len() == 2 && a[1] == "--version" {
        println!("NoVPN First v{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // The kernel passes the viavpn launcher path between the interpreter
    // option and the original arguments. Do not treat it as a command.
    if let [_, action, _, args @ ..] = a.as_slice() {
        if action == "--via" {
            return via::run(args);
        }
    }
    let [helper, action, mode, cmd, rest @ ..] = a.as_slice() else {
        return Err(io::Error::other("missing command"));
    };
    let mark = target(mode)?;
    let mut program = if action == "shell" {
        let mut shell = Command::new("/bin/sh");
        shell.arg("-c");
        if let Some(line) = launch::insert(cmd, helper, mark) {
            // After Steam has established its scope, verify before reaper/Proton.
            return Err(shell.arg(line).args(rest).exec());
        }
        // A custom shell expression is passed through byte-for-byte. The
        // latest safe check point we know about in this case is before sh.
        shell.arg(cmd);
        shell
    } else if action == "check" || action == "verify" {
        Command::new(cmd)
    } else {
        return Err(io::Error::other("unknown launch check"));
    };
    program.args(rest);
    if mark == 0 {
        // With packet-only marking an unmarked socket in novpn.slice still
        // bypasses the VPN. Never let a VPN request inherit that cgroup.
        if direct_group(&fs::read("/proc/self/cgroup")?)? || !matches_mark(0)? {
            if action == "verify" || !Path::new(via::RUNNER).is_file() {
                return Err(io::Error::other(
                    "viavpn: still on the direct route, launch cancelled",
                ));
            }
            // One recovery only. No global rules or changes to the parent.
            let args = std::iter::once(program.get_program()).chain(program.get_args());
            return Err(via::vpn_scope(args)
                .arg("--")
                .arg(helper)
                .args(["verify", "vpn"])
                .arg(program.get_program())
                .args(program.get_args())
                .exec());
        }
        if dns_mode::inherited() {
            return Err(Command::new("/usr/local/lib/novpn/novpn-core")
                .arg("dns-system")
                .arg(program.get_program())
                .args(program.get_args())
                .exec());
        }
    } else {
        ready(mark)?;
    }
    Err(program.exec())
}

fn main() {
    if let Err(e) = launch() {
        eprintln!("NoVPN: {e}");
        process::exit(if e.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_is_reserved_for_vpn() {
        for s in ["0", "0x0", "not-a-number", "0x100000000", "123;exit", ""] {
            assert!(target(s.as_ref()).is_err());
        }
        assert_eq!(target("vpn".as_ref()).unwrap(), 0);
        assert_eq!(target("8228".as_ref()).unwrap(), 0x2024);
        assert_eq!(target("0xf0002024".as_ref()).unwrap(), 0xf0002024);
    }
    #[test]
    fn packet_only_direct_group_must_not_pass_a_vpn_check() {
        assert!(
            direct_group(b"0::/user.slice/novpn.slice/novpn-systemdns.slice/x.scope\n").unwrap()
        );
        assert!(!direct_group(b"0::/user.slice/app.slice/viavpn-1.scope\n").unwrap());
        assert!(!direct_group(b"0::/app.slice/a-novpn.slice/x.scope\n").unwrap());
        assert!(direct_group(b"").is_err());
    }
}
