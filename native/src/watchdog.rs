//! Use the same main thread for kernel events, worker completion and sd_notify.
//! A separate heartbeat thread could keep a stuck listener alive forever.
use super::{poll, timeout, PollFd};
use std::ffi::{c_int, c_long};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::process::{self, Command};
use std::time::{Duration, Instant};

const WORKER_LIMIT: Duration = Duration::from_secs(60);

unsafe extern "C" {
    fn syscall(nr: c_long, ...) -> c_long;
}

fn pidfd(pid: u32) -> io::Result<OwnedFd> {
    // Linux x86_64 and aarch64. The user-space helper is our unreaped child.
    const PIDFD_OPEN: c_long = 434;
    if !cfg!(any(target_arch = "x86_64", target_arch = "aarch64")) {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // SAFETY: two scalar arguments, no pointer crosses the syscall boundary.
    let fd = unsafe { syscall(PIDFD_OPEN, pid as c_long, 0 as c_long) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pidfd_open returned a new descriptor owned only by us.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as c_int) })
}

fn interval(usec: Option<&str>, pid: Option<&str>) -> io::Result<Option<Duration>> {
    if pid.is_some_and(|p| p.parse::<u32>().ok() != Some(process::id())) {
        return Ok(None);
    }
    match usec {
        None | Some("0") => Ok(None),
        Some(value) => {
            let micros = value
                .parse::<u64>()
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            // Reject invalid deadlines rather than enter a zero-timeout loop.
            if micros < 2_000 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            Ok(Some(Duration::from_micros(micros / 2)))
        }
    }
}

pub struct Notify {
    socket: UnixDatagram,
    addr: SocketAddr,
    beat: Option<(Instant, Duration)>,
}

impl Notify {
    pub fn ready() -> io::Result<Self> {
        let address = std::env::var_os("NOTIFY_SOCKET")
            .ok_or_else(|| io::Error::other("start through systemd"))?;
        let addr = match address.as_bytes().strip_prefix(b"@") {
            Some(name) => SocketAddr::from_abstract_name(name)?,
            None => SocketAddr::from_pathname(address)?,
        };
        let period = interval(
            std::env::var("WATCHDOG_USEC").ok().as_deref(),
            std::env::var("WATCHDOG_PID").ok().as_deref(),
        )?;
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        // Resolve the notification path once, not on every idle heartbeat.
        socket.connect_addr(&addr)?;
        socket.send(b"READY=1\nSTATUS=Listening for network changes")?;
        Ok(Self {
            socket,
            addr,
            beat: period.map(|p| (Instant::now() + p, p)),
        })
    }

    /// The heartbeat never arms a worker, resets retries, or reads routing state.
    pub fn wait_ms(&mut self, work: Option<Instant>) -> io::Result<c_int> {
        let now = Instant::now();
        let Some((next, period)) = &mut self.beat else {
            return Ok(timeout(work, now));
        };
        if now >= *next {
            if let Err(e) = self.socket.send(b"WATCHDOG=1") {
                if !matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::NotConnected
                ) {
                    return Err(e);
                }
                // A re-executed manager may have replaced its datagram socket.
                self.socket.connect_addr(&self.addr)?;
                self.socket.send(b"WATCHDOG=1")?;
            }
            *next = now + *period;
        }
        Ok(timeout(Some(work.map_or(*next, |t| t.min(*next))), now))
    }

    /// systemctl waits for a oneshot that can legitimately take up to 50 s.
    /// A pidfd wakes us on exit, without checking the child in a polling loop.
    /// A wedged manager/client must not be able to earn heartbeats forever.
    pub fn start(&mut self, unit: &str) -> io::Result<bool> {
        let mut child = Command::new("/usr/bin/systemctl")
            .args(["start", unit])
            .env_remove("NOTIFY_SOCKET")
            .env_remove("WATCHDOG_USEC")
            .env_remove("WATCHDOG_PID")
            .spawn()?;
        let result = self.wait_child(child.id());
        if result.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        result?;
        Ok(status.success())
    }

    fn wait_child(&mut self, pid: u32) -> io::Result<()> {
        let handle = pidfd(pid)?;
        let mut fd = PollFd {
            fd: handle.as_raw_fd(),
            events: 1,
            revents: 0,
        };
        let end = Instant::now() + WORKER_LIMIT;
        loop {
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "systemctl start timed out",
                ));
            }
            let wait = self.wait_ms(Some(end))?;
            // SAFETY: one live pollfd backed by an owned process descriptor.
            match unsafe { poll(&mut fd, 1, wait) } {
                0 => continue,
                -1 => {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
                _ if fd.revents & 1 != 0 => return Ok(()),
                _ => return Err(io::Error::other("lost systemctl pidfd")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_intended_process_can_arm_a_nonzero_interval() {
        let me = process::id().to_string();
        assert_eq!(interval(None, None).unwrap(), None);
        assert_eq!(interval(Some("0"), None).unwrap(), None);
        assert_eq!(interval(Some("6000000"), Some("0")).unwrap(), None);
        assert_eq!(
            interval(Some("6000000"), Some(&me)).unwrap(),
            Some(Duration::from_secs(3))
        );
        for bad in ["", "abc", "-1", "1", "1250"] {
            assert!(interval(Some(bad), None).is_err());
        }
    }

    #[test]
    fn a_due_heartbeat_does_not_create_or_delay_real_work() {
        let addr =
            SocketAddr::from_abstract_name(format!("novpn-test-{}", process::id()).as_bytes())
                .unwrap();
        let receiver = UnixDatagram::bind_addr(&addr).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let socket = UnixDatagram::unbound().unwrap();
        socket.connect_addr(&addr).unwrap();
        let mut n = Notify {
            socket,
            addr,
            beat: None,
        };
        assert_eq!(n.wait_ms(None).unwrap(), -1);
        let now = Instant::now();
        n.beat = Some((now, Duration::from_secs(3)));
        assert_eq!(n.wait_ms(Some(now)).unwrap(), 0);
        let mut bytes = [0; 128];
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 10);
        assert_eq!(&bytes[..10], b"WATCHDOG=1");
        assert!((1..=3000).contains(&n.wait_ms(None).unwrap()));
        assert!(n.wait_ms(Some(now + Duration::from_millis(100))).unwrap() <= 100);
        assert_eq!(
            receiver.recv(&mut bytes).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(receiver);
        let receiver = UnixDatagram::bind_addr(&n.addr).unwrap();
        receiver.set_nonblocking(true).unwrap();
        n.beat = Some((now, Duration::from_secs(3)));
        n.wait_ms(None).unwrap();
        assert_eq!(receiver.recv(&mut bytes).unwrap(), 10);
    }
}
