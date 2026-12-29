//! System-wide NoVPN event listener, independent of Steam or logged-in users.
//! When idle, wake only to notify systemd. Workers take the existing network
//! lock and read system state themselves. Never pass event data to a command.
mod net_events;
mod route_guard;
mod watchdog;

use std::ffi::{c_int, CString, OsStr};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RUN: &str = "/run/novpn";
const DOMAIN_DUE: &str = "/run/novpn/domains.next";
const QUIET: Duration = Duration::from_millis(250);
const MAX_BATCH: Duration = Duration::from_millis(1500);
const COOLDOWN: Duration = Duration::from_secs(1);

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
    fn geteuid() -> u32;
}

struct Files {
    file: File,
    config: i32,
    runtime: i32,
}

#[derive(Default)]
struct Change {
    sync: bool,
    domains: bool,
    sessions: bool,
}

impl Files {
    fn new() -> io::Result<Self> {
        // SAFETY: flags only. The returned descriptor has one owner.
        let fd = unsafe { inotify_init1(0x800 | 0x80000) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let add = |name: &str| Self::add(&file, Path::new(name), 0x0c | 0xfc0);
        let config = add("/etc")?;
        let runtime = add(RUN)?;
        let s = Self {
            file,
            config,
            runtime,
        };
        s.sessions()?;
        Ok(s)
    }

    fn add(file: &File, path: &Path, events: u32) -> io::Result<i32> {
        let name = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: IN_ONLYDIR | IN_DONT_FOLLOW and a live NUL-terminated path.
        let wd = unsafe { inotify_add_watch(file.as_raw_fd(), name.as_ptr(), events | 0x03000000) };
        if wd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(wd)
        }
    }

    fn sessions(&self) -> io::Result<()> {
        // The two slice inode numbers are part of the nft rule. Only watch
        // their parents, not game process files or individual Steam scopes.
        for item in fs::read_dir(RUN)? {
            let item = item?;
            let name = item.file_name();
            let Some(uid) = name
                .to_str()
                .and_then(|v| v.strip_prefix("mark-"))
                .and_then(|v| v.parse::<u32>().ok())
            else {
                continue;
            };
            let user = Path::new("/sys/fs/cgroup/user.slice")
                .join(format!("user-{uid}.slice/user@{uid}.service"));
            for dir in [user.as_path(), &user.join("novpn.slice")] {
                if let Err(e) = Self::add(&self.file, dir, 0x3c0) {
                    if e.kind() != io::ErrorKind::NotFound {
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    fn drain(&mut self, out: &mut Change) -> io::Result<()> {
        let mut buf = [0u8; 16384];
        for _ in 0..16 {
            let n = match self.file.read(&mut buf) {
                Ok(0) => return Err(io::Error::other("inotify closed")),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let mut records = &buf[..n];
            while records.len() >= 16 {
                let wd = i32::from_ne_bytes(records[..4].try_into().unwrap());
                let mask = u32::from_ne_bytes(records[4..8].try_into().unwrap());
                let len = u32::from_ne_bytes(records[12..16].try_into().unwrap()) as usize;
                if len > records.len() - 16 {
                    return Err(io::Error::other("truncated inotify record"));
                }
                let name = records[16..16 + len]
                    .split(|b| *b == 0)
                    .next()
                    .unwrap_or_default();
                if mask & 0x4000 != 0 {
                    // IN_Q_OVERFLOW
                    out.sync = true;
                    out.domains = true;
                    out.sessions = true;
                } else if (wd == self.config || wd == self.runtime) && mask & 0x8c00 != 0 {
                    return Err(io::Error::other("watched directory replaced"));
                } else if wd == self.config {
                    out.sync |= matches!(name, b"novpn.conf" | b"novpn-dns.conf");
                } else if wd == self.runtime {
                    out.sync |= name == b"network-event";
                    // Recover from deletion, atomic replacement, edits or
                    // chmod. The owner publisher skips identical contents
                    // and permissions, so reconciliation reaches a fixed point.
                    out.sync |= name == b"dns-tunnels" && mask & 0x2cc != 0;
                    // A non-atomic writer may have created an empty file.
                    // Only inspect its contents after close or rename/removal.
                    out.domains |= name == b"domains.next" && mask & 0x2c8 != 0;
                    out.sessions |= name.starts_with(b"mark-");
                } else if matches!(name, b"novpn.slice" | b"novpn-systemdns.slice") {
                    out.sessions = true;
                    out.sync = true;
                }
                records = &records[16 + len..];
            }
        }
        if out.sessions {
            self.sessions()?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Pending {
    first: Option<Instant>,
    due: Option<Instant>,
    earliest: Option<Instant>,
    failures: usize,
}

impl Pending {
    fn event(&mut self, now: Instant) {
        let first = *self.first.get_or_insert(now);
        let at = (now + QUIET).min(first + MAX_BATCH);
        self.due = Some(self.earliest.map_or(at, |min| at.max(min)));
    }
    fn complete(&mut self, now: Instant, success: bool) {
        self.first = None;
        self.due = None;
        self.earliest = Some(now + COOLDOWN);
        if success {
            self.failures = 0;
        } else {
            // Recover from a transient DHCP or service race. A permanent
            // configuration error must not turn into a recurring timer.
            if let Some(seconds) = [1, 3, 10].get(self.failures) {
                self.due = Some(now + Duration::from_secs(*seconds));
            }
            self.failures = self.failures.saturating_add(1);
        }
    }
}

fn domain_deadline() -> io::Result<Option<Instant>> {
    let text = match fs::read_to_string(DOMAIN_DUE) {
        Ok(x) => x,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // Let the domain worker rebuild a damaged date without taking the
    // network listener down. It re-reads configuration under the same lock.
    let ts = text.trim().parse::<u64>().unwrap_or_default();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let remaining = Duration::from_secs(ts).saturating_sub(now);
    // A wall-clock correction must not leave the cache untouched indefinitely.
    Ok(Some(
        Instant::now() + remaining.min(Duration::from_secs(300)),
    ))
}

fn timeout(deadline: Option<Instant>, now: Instant) -> c_int {
    match deadline {
        None => -1,
        Some(t) => t
            .saturating_duration_since(now)
            .as_nanos()
            .div_ceil(1_000_000)
            .min(c_int::MAX as u128) as c_int,
    }
}

fn serve() -> io::Result<()> {
    let route = net_events::routes()?;
    let nft = net_events::firewall()?;
    let mut files = Files::new()?;
    let mut fds = [&route, &nft, &files.file].map(|file| PollFd {
        fd: file.as_raw_fd(),
        events: 1,
        revents: 0,
    });
    // Subscribe before the first sync so that even a change during boot or a
    // worker run is queued. A manual restart also repairs any missed changes.
    let mut pending = Pending::default();
    pending.event(Instant::now());
    let mut domains = None;
    let mut health = watchdog::Notify::ready()?;
    loop {
        let wait = health.wait_ms(pending.due.or(domains))?;
        // SAFETY: the three descriptors and their files remain live through poll.
        if unsafe { poll(fds.as_mut_ptr(), fds.len(), wait) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if fds.iter().any(|fd| fd.revents & (0x10 | 0x20) != 0) || fds[2].revents & 8 != 0 {
            return Err(io::Error::other("notification source disconnected"));
        }
        let mut changes = Change::default();
        for (i, sock) in [&route, &nft].iter().enumerate() {
            if fds[i].revents != 0 {
                changes.sync |= net_events::drain(sock, i == 1)?;
            }
        }
        if fds[2].revents != 0 {
            files.drain(&mut changes)?;
        }
        if changes.domains {
            domains = domain_deadline()?;
        }
        let now = Instant::now();
        if changes.sync {
            pending.event(now);
        }
        if pending.due.or(domains).is_none_or(|t| t > now) {
            continue;
        }
        let unit = if pending.due.is_some() {
            "novpn-maintain.service"
        } else {
            "novpn-domains.service"
        };
        // Wait for the oneshot to finish. Events stay queued while it runs,
        // ensuring that a change during a slow DNS request is not lost.
        let ok = health.start(unit)?;
        if !ok {
            eprintln!("NoVPN: {unit} failed");
        }
        pending.complete(Instant::now(), ok);
        domains = if ok { domain_deadline()? } else { None };
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args == [OsStr::new("--version")] {
        println!("NoVPN Network v{}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    // SAFETY: geteuid has no arguments.
    if unsafe { geteuid() } != 0 {
        return Err(io::Error::other("expected a system service"));
    }
    match args.as_slice() {
        [arg] if arg == "--service" => serve(),
        [cmd, op, mark, iface] if cmd == "--firewall" => route_guard::render(op, mark, iface),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_blocks_until_a_real_event() {
        let now = Instant::now();
        let mut p = Pending::default();
        assert_eq!(timeout(p.due, now), -1);
        for n in 0..5 {
            p.event(now + Duration::from_millis(n * 30));
        }
        assert_eq!(timeout(p.due, now), 370);
        p.complete(now + Duration::from_millis(501), true);
        assert_eq!(timeout(p.due, now), -1);
        p.event(now + Duration::from_millis(510));
        assert_eq!(timeout(p.due, now), 1501);
    }
    #[test]
    fn a_storm_cannot_postpone_repairs_indefinitely() {
        let t = Instant::now();
        let mut p = Pending::default();
        for n in 0..21 {
            p.event(t + Duration::from_millis(n * 100));
        }
        assert_eq!(p.due, Some(t + MAX_BATCH));
        assert_eq!(timeout(p.due, t + MAX_BATCH), 0);
    }
    #[test]
    fn only_a_failed_worker_arms_bounded_retries() {
        let t = Instant::now();
        let mut p = Pending::default();
        for expected in [1000, 3000, 10000, -1] {
            p.complete(t, false);
            assert_eq!(timeout(p.due, t), expected);
        }
        p.event(t + Duration::from_secs(30));
        p.complete(t + Duration::from_secs(31), true);
        assert_eq!(timeout(p.due, t), -1);
        p.complete(t + Duration::from_secs(32), false);
        assert_eq!(timeout(p.due, t + Duration::from_secs(32)), 1000);
    }
}
