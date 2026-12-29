use crate::{config::RUN, euid, invalid, open_flags::NOFOLLOW, uid};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub fn root() -> io::Result<()> {
    if uid() != 0 || euid() != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
pub fn ensure_run() -> io::Result<()> {
    root()?;
    fs::create_dir_all(RUN)?;
    let st = fs::symlink_metadata(RUN)?;
    if !st.is_dir() || st.uid() != 0 || st.mode() & 0o022 != 0 {
        return Err(io::Error::other("Небезопасный каталог /run/novpn."));
    }
    Ok(())
}
pub fn unlink(path: impl AsRef<Path>) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}
pub fn lock(path: &str, wait: bool) -> io::Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .append(true)
        .custom_flags(NOFOLLOW)
        .mode(0o600)
        .open(path)?;
    if wait {
        f.lock()?
    } else {
        f.try_lock()
            .map_err(|_| io::Error::other("Настройка или установка NoVPN уже выполняется."))?
    }
    Ok(f)
}
static COUNT: AtomicU64 = AtomicU64::new(0);
pub fn atomic(path: impl AsRef<Path>, text: &str, mode: u32) -> io::Result<()> {
    let path = path.as_ref();
    let dir = path.parent().ok_or_else(invalid)?;
    let (tmp, mut file) = loop {
        let tmp = dir.join(format!(
            ".novpn-{}-{}",
            process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        file.write_all(text.as_bytes())?;
        file.set_permissions(Permissions::from_mode(mode))?;
        let persistent = dir == Path::new("/etc") || dir == Path::new("/etc/novpn-apps");
        if persistent {
            file.sync_all()?
        }
        fs::rename(&tmp, path)?;
        if persistent {
            File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub fn store(path: &str, text: &str, mode: u32) -> io::Result<()> {
    if fs::read_to_string(path).is_ok_and(|s| s == text) {
        return Ok(());
    }
    atomic(path, text, mode)
}
pub fn ctl(args: &[&str]) -> io::Result<bool> {
    Ok(Command::new("/usr/bin/systemctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()?
        .success())
}
pub fn require(args: &[&str]) -> io::Result<()> {
    if !ctl(args)? {
        return Err(io::Error::other(format!(
            "systemctl {} failed",
            args.join(" ")
        )));
    }
    Ok(())
}

#[repr(C)]
struct Peer {
    pid: i32,
    uid: u32,
    gid: u32,
}
#[repr(C)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}
unsafe extern "C" {
    pub fn getsockopt(
        fd: i32,
        level: i32,
        name: i32,
        data: *mut std::ffi::c_void,
        size: *mut u32,
    ) -> i32;
    fn poll(fds: *mut PollFd, count: usize, ms: i32) -> i32;
}
pub fn wait(fds: &mut [PollFd], timeout: Duration) -> io::Result<bool> {
    let ms = timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
    // SAFETY: the live pollfd slice has exactly the advertised length.
    let n = unsafe { poll(fds.as_mut_ptr(), fds.len(), ms) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n > 0)
}
pub fn peer(socket: &UnixStream, expected: u32) -> io::Result<u32> {
    let mut p = Peer {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<Peer>() as u32;
    // SAFETY: Linux SO_PEERCRED on the accepted socket. A client cannot
    // supply a target PID, user ID, group name, mark or interface.
    if unsafe {
        getsockopt(
            socket.as_raw_fd(),
            1,
            17,
            (&mut p as *mut Peer).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len != size_of::<Peer>() as u32 || p.pid <= 0 || p.uid != expected {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(p.pid as u32)
}
pub fn listener() -> io::Result<UnixListener> {
    use std::env;
    root()?;
    if env::var("LISTEN_PID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        != Some(process::id())
        || env::var("LISTEN_FDS").as_deref() != Ok("1")
        || !Path::new("/proc/self/fd/3").is_symlink()
    {
        return Err(io::Error::other("Нужен системный сокет NoVPN."));
    }
    // SAFETY: systemd passed exactly one descriptor owned by this process.
    let socket = unsafe { UnixListener::from_raw_fd(3) };
    socket.local_addr()?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    #[test]
    fn peer_credentials_are_enforced() {
        let (server, _client) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(
            super::peer(&server, crate::uid()).unwrap(),
            std::process::id()
        );
        assert_eq!(
            super::peer(&server, crate::uid() + 1).unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }
}
