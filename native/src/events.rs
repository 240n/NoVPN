//! Small Linux ABI boundary. All other code uses the standard library only.
use crate::scan::Inventory;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{c_int, c_short, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const MAX_ARRIVALS: usize = 16;
// Linux fcntl.h on the two architectures supported by build_native.py.
pub const NONBLOCK: i32 = 0x800;
pub use crate::open_flags::NOFOLLOW;
const CLOEXEC: i32 = 0x80000;
const DIR_EVENTS: u32 = 0xFC0 | 0x01000000 | 0x02000000; // moves, create, delete, self, ONLYDIR, DONT_FOLLOW
static STOP: AtomicBool = AtomicBool::new(false);
static REFRESH: AtomicBool = AtomicBool::new(false);

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}
unsafe extern "C" {
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, path: *const std::ffi::c_char, mask: u32) -> c_int;
    fn inotify_rm_watch(fd: c_int, wd: c_int) -> c_int;
    fn poll(fds: *mut PollFd, count: usize, timeout: c_int) -> c_int;
    fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    fn geteuid() -> u32;
}
extern "C" fn handle(sig: c_int) {
    if sig == 1 {
        REFRESH.store(true, Ordering::Relaxed)
    } else {
        STOP.store(true, Ordering::Relaxed)
    }
}

pub fn user() -> u32 {
    // SAFETY: geteuid has no input and does not dereference memory.
    unsafe { geteuid() }
}
pub fn setup() {
    // SAFETY: handlers are static and only perform lock-free atomic stores.
    unsafe {
        signal(1, handle);
        signal(2, handle);
        signal(15, handle);
    }
}
pub fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}
pub fn refresh() -> bool {
    REFRESH.swap(false, Ordering::Relaxed)
}

#[derive(Default)]
pub struct Wake {
    pub dirty: bool,
    pub arrival: bool,
}

impl Wake {
    /// Keep seven immediate passes and at most one more for each 50 ms
    /// already elapsed in this 250 ms burst window. A steady stream of
    /// spaced launches must not pay another 50 ms just for being eighth.
    pub fn batch_delay(&self, burst: u32, elapsed: Duration) -> Duration {
        let batch = if self.arrival {
            Duration::from_micros(450)
        } else {
            Duration::from_millis(3)
        };
        let slot = 50 * u64::from(burst.saturating_sub(7).min(5));
        batch.max(
            Duration::from_millis(slot)
                .saturating_sub(elapsed)
                .min(Duration::from_millis(50)),
        )
    }

    fn record(&mut self, mask: u32) {
        const DIRECTORY: u32 = 0x40000000;
        const NEW: u32 = 0x100 | 0x80; // IN_CREATE | IN_MOVED_TO
        self.dirty |= mask & (DIRECTORY | 0x4000 | 0x8000 | 0x400 | 0x800) != 0;
        self.arrival |= mask & DIRECTORY != 0 && mask & NEW != 0;
    }
}

pub struct Watcher {
    file: Option<File>,
    watched: BTreeMap<String, (i32, u64)>,
    pub degraded: bool,
}
impl Watcher {
    pub fn new(disable: bool) -> Self {
        let file = if disable {
            None
        } else {
            // SAFETY: new fd becomes a uniquely owned File, checked for failure first.
            let fd = unsafe { inotify_init1(NONBLOCK | CLOEXEC) };
            if fd < 0 {
                None
            } else {
                Some(unsafe { File::from_raw_fd(fd) })
            }
        };
        Self {
            file,
            watched: BTreeMap::new(),
            degraded: true,
        }
    }
    pub fn reconcile(&mut self, root: &Path, info: &Inventory) {
        let Some(file) = &self.file else { return };
        let fd = file.as_raw_fd();
        self.degraded = false;
        let mut wanted = info.groups.clone();
        let base = std::fs::metadata(root)
            .ok()
            .map(|m| std::os::unix::fs::MetadataExt::ino(&m))
            .unwrap_or_default();
        wanted.insert(String::new(), base);
        let mut removed = BTreeSet::new();
        self.watched.retain(|name, (wd, ino)| {
            if wanted.get(name) == Some(ino) {
                return true;
            }
            removed.insert(*wd);
            false
        });
        for wd in removed {
            // SAFETY: both descriptors belong to this watch set. Already removed
            // watches may return EINVAL and are safely ignored.
            unsafe {
                inotify_rm_watch(fd, wd);
            }
        }
        for (name, ino) in wanted {
            if self.watched.contains_key(&name) {
                continue;
            }
            let full = root.join(&name);
            let Ok(path) = CString::new(OsStr::new(&full).as_bytes()) else {
                self.degraded = true;
                continue;
            };
            // SAFETY: path is a NUL-terminated owned CString for this call.
            let wd = unsafe { inotify_add_watch(fd, path.as_ptr(), DIR_EVENTS) };
            if wd < 0 {
                self.degraded = true;
                continue;
            }
            self.watched.insert(name, (wd, ino));
        }
    }

    pub fn wait(&mut self, delay: Duration, feed: i32, root: &Path, awaiting: &[String]) -> Wake {
        let fd = self.file.as_ref().map(AsRawFd::as_raw_fd).unwrap_or(-1);
        let ms = delay.as_millis().clamp(1, 30000) as i32;
        let (tree, readable) = if awaiting.is_empty() {
            ready(fd, feed, ms)
        } else {
            ready_or_populated(fd, feed, ms, root, awaiting)
        };
        let mut wake = Wake {
            dirty: readable,
            arrival: false,
        };
        if !tree {
            return wake;
        }
        let Some(file) = self.file.as_mut() else {
            return wake;
        };
        let mut buf = [0u8; 16384];
        for _ in 0..8 {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut pos = 0;
                    while n - pos >= 16 {
                        let head = &buf[pos..pos + 16];
                        let mask = u32::from_ne_bytes(head[4..8].try_into().unwrap());
                        wake.record(mask);
                        let len = u32::from_ne_bytes(head[12..16].try_into().unwrap()) as usize;
                        if mask & 0x4000 != 0 {
                            self.watched.clear()
                        } // queue overflow
                        if len > n - pos - 16 {
                            break;
                        }
                        pos += 16 + len;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.degraded = true;
                    self.file = None;
                    wake.dirty = true;
                    return wake;
                }
            }
        }
        wake
    }
}

/// cgroup.procs itself does not send directory events when the first PID
/// arrives. Read cgroup.events before poll so an arrival between the scan
/// and arming the wait is not lost. POLLPRI wakes us only on a change, not
/// ordinary file readability. A timeout or population wakeup needs just a
/// fresh sample, not the directory rebuild and burst delay of an inotify event.
fn ready_or_populated(
    fd: i32,
    feed: i32,
    ms: i32,
    root: &Path,
    awaiting: &[String],
) -> (bool, bool) {
    const POLLPRI: i16 = 2;
    let mut desc = [PollFd {
        fd: -1,
        events: POLLPRI,
        revents: 0,
    }; 2 + MAX_ARRIVALS];
    desc[0] = PollFd {
        fd,
        events: 1,
        revents: 0,
    };
    desc[1] = PollFd {
        fd: feed,
        events: 1,
        revents: 0,
    };
    // A population notification may beat the launcher's exec by a few
    // hundred microseconds. Coalesce only that hand-off, without touching
    // timer wakeups, reading /proc in a loop or rebuilding the directory tree.
    let populated = || {
        std::thread::sleep(Duration::from_micros(420));
        (false, false)
    };
    let mut handles = Vec::with_capacity(awaiting.len().min(MAX_ARRIVALS));
    for name in awaiting.iter().take(MAX_ARRIVALS) {
        let path = root.join(name).join("cgroup.events");
        let Ok(mut events) = File::options()
            .read(true)
            .custom_flags(NOFOLLOW | NONBLOCK)
            .open(path)
        else {
            continue;
        };
        let mut buf = [0u8; 256];
        let Ok(n) = events.read(&mut buf) else {
            continue;
        };
        if buf[..n]
            .split(|b| *b == b'\n')
            .any(|line| line == b"populated 1")
        {
            // "populated" includes the entire subtree. An empty parent
            // with a populated child must not consume the whole retry
            // budget by waking immediately on every pass.
            if local_member(&root.join(name)) {
                return populated();
            }
            continue;
        }
        desc[2 + handles.len()].fd = events.as_raw_fd();
        handles.push(events);
    }
    // SAFETY: two fixed pollfds and one per open handle, all live until return.
    if unsafe { poll(desc.as_mut_ptr(), 2 + handles.len(), ms) } <= 0 {
        return (false, false);
    }
    if desc[0].revents == 0
        && desc[1].revents == 0
        && desc[2..].iter().any(|d| d.revents & POLLPRI != 0)
    {
        return populated();
    }
    (desc[0].revents != 0, desc[1].revents != 0)
}

fn local_member(folder: &Path) -> bool {
    let mut first = [0u8; 1];
    File::options()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(folder.join("cgroup.procs"))
        .and_then(|mut file| file.read(&mut first))
        .is_ok_and(|n| n == 1 && first[0].is_ascii_digit())
}

/// Disabled inputs use a negative descriptor. Readiness includes EOF and
/// hangup so neither side of the optional Steam pipe can be left spinning.
pub fn ready(fd: i32, other: i32, timeout: i32) -> (bool, bool) {
    let mut desc = [
        PollFd {
            fd,
            events: 1,
            revents: 0,
        },
        PollFd {
            fd: other,
            events: 1,
            revents: 0,
        },
    ];
    // SAFETY: the two pollfd records are live until poll returns.
    if unsafe { poll(desc.as_mut_ptr(), desc.len(), timeout) } <= 0 {
        return (false, false);
    }
    (desc[0].revents != 0, desc[1].revents != 0)
}

pub fn watch_file(path: &Path) -> io::Result<File> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: fd is uniquely owned by the returned File. The CString remains
    // valid until inotify_add_watch returns.
    let fd = unsafe { inotify_init1(NONBLOCK | CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    if unsafe { inotify_add_watch(fd, name.as_ptr(), 0x2 | 0x8 | 0xc00 | 0x02000000) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn populated_descendant_does_not_consume_parent_retry() {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("novpn-empty-test-{}-{ts}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let name = "empty.service".to_owned();
        let folder = path.join(&name);
        fs::create_dir(&folder).unwrap();
        let events = folder.join("cgroup.events");
        let pids = folder.join("cgroup.procs");
        fs::write(&events, b"populated 1\nfrozen 0\n").unwrap();
        fs::write(&pids, b"").unwrap();
        // A ready secondary fd distinguishes a real poll from returning
        // immediately for a process that joined between sample and poll.
        let reader = File::open(&events).unwrap();
        let poll_group = || {
            ready_or_populated(
                -1,
                reader.as_raw_fd(),
                100,
                &path,
                std::slice::from_ref(&name),
            )
        };
        assert_eq!(poll_group(), (false, true));
        fs::write(&pids, b"55\n").unwrap();
        assert_eq!(poll_group(), (false, false));
        fs::write(&events, b"populated 0\nfrozen 0\n").unwrap();
        assert_eq!(poll_group(), (false, true));
        fs::remove_dir_all(path).unwrap();
    }
}

#[cfg(test)]
mod wake_tests {
    use super::*;
    #[test]
    fn the_rate_cap_counts_time_already_spent_on_spaced_launches() {
        let new = Wake {
            dirty: true,
            arrival: true,
        };
        let ms = Duration::from_millis;
        assert_eq!(new.batch_delay(7, ms(3)), Duration::from_micros(450));
        assert_eq!(new.batch_delay(8, ms(3)), ms(47));
        assert_eq!(new.batch_delay(8, ms(170)), Duration::from_micros(450));
        assert_eq!(new.batch_delay(11, ms(186)), ms(14));
        assert_eq!(new.batch_delay(12, ms(217)), ms(33));
        let mut elapsed = Duration::ZERO;
        for i in 1..=12 {
            elapsed += new.batch_delay(i, elapsed);
            if i >= 8 {
                assert!(elapsed >= ms(50 * u64::from(i - 7)));
            }
        }
        assert_eq!(elapsed, ms(250));
    }

    #[test]
    fn only_a_new_directory_gets_the_short_batch_window() {
        let mut w = Wake::default();
        w.record(0x100); // ordinary file
        assert!(!w.dirty && !w.arrival);
        w.record(0x40000200); // removed directory
        assert!(w.dirty && !w.arrival);
        w.record(0x40000080); // moved in
        w.record(0x8000); // ignored watch must not erase the arrival
        assert!(w.dirty && w.arrival);
        let mut created = Wake::default();
        created.record(0x40000100);
        assert!(created.dirty && created.arrival);
    }
}
