//! Optional second source of evidence, running with the login user's UID.
//! Watch only new entries. Never replay a previous session or use the name,
//! arguments or filesystem paths of a game as privileged input.
use crate::events;
use crate::model::{number, App, Pid};
use crate::scan::{process_start, Roots, Scanner};
use crate::settings;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant};

fn entry(line: &[u8]) -> Option<(bool, App, Pid)> {
    let line = std::str::from_utf8(line).ok()?;
    let (stamp, body) = line.strip_prefix('[')?.split_once("] AppID ")?;
    if stamp.len() != 19
        || !stamp
            .bytes()
            .all(|c| c.is_ascii_digit() || b" -:".contains(&c))
    {
        return None;
    }
    if let Some((id, rest)) = body.split_once(" adding PID ") {
        let (pid, _) = rest.split_once(" as a tracked process")?;
        return Some((true, number(id)?, number(pid)?));
    }
    let (id, rest) = body.split_once(" no longer tracking PID ")?;
    let (pid, _) = rest.split_once(',')?;
    Some((false, number(id)?, number(pid)?))
}

fn open(path: &Path) -> io::Result<(File, File, u64)> {
    // O_NOFOLLOW + O_NONBLOCK. The log may be rotated while Steam is open.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(events::NOFOLLOW | events::NONBLOCK)
        .open(path)?;
    let info = file.metadata()?;
    if !info.is_file() || info.uid() != events::user() {
        return Err(io::Error::other("not the user's log"));
    }
    let changed = events::watch_file(path)?;
    let offset = file.seek(SeekFrom::End(0))?;
    Ok((file, changed, offset))
}

pub fn reader() -> io::Result<()> {
    let home =
        PathBuf::from(std::env::var_os("HOME").ok_or_else(|| io::Error::other("missing HOME"))?);
    let proc = PathBuf::from(std::env::var_os("NOVPN_TEST_PROC").unwrap_or_else(|| "/proc".into()));
    let mut files = [
        ".local/share/Steam/logs/gameprocess_log.txt",
        ".steam/steam/logs/gameprocess_log.txt",
    ]
    .into_iter()
    .map(|rel| home.join(rel));
    let Some((path, (mut file, mut watcher, mut offset))) =
        files.find_map(|path| open(&path).ok().map(|r| (path, r)))
    else {
        return Ok(());
    };
    let mut output = io::stdout().lock();
    writeln!(output, "ready")?;
    output.flush()?;
    let mut part = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let (activity, closed) = events::ready(watcher.as_raw_fd(), 0, 30000);
        if closed {
            break;
        }
        if !activity {
            continue;
        }
        // Drain one batch, then one bounded read of the new tail.
        if watcher.read(&mut buf)? == 0 {
            break;
        }
        let current = std::fs::symlink_metadata(&path)?;
        if current.ino() != file.metadata()?.ino() || current.len() < offset {
            (file, watcher, offset) = open(&path)?;
            part.clear();
            continue;
        }
        let count = current.len() - offset;
        if count > 131072 {
            offset = file.seek(SeekFrom::End(0))?;
            part.clear();
            continue;
        }
        let mut bytes = Vec::new();
        (&mut file).take(count).read_to_end(&mut bytes)?;
        offset += bytes.len() as u64;
        for data in bytes.split_inclusive(|c| *c == b'\n') {
            if part.len() <= 1024 {
                part.extend_from_slice(data);
            }
            if !data.ends_with(b"\n") {
                continue;
            }
            if let Some((add, app, pid)) = entry(&part).filter(|_| part.len() <= 1024) {
                let start = if add {
                    let Some(v) = process_start(&proc, pid) else {
                        part.clear();
                        continue;
                    };
                    v
                } else {
                    0
                };
                writeln!(
                    output,
                    "{} {app} {pid} {start}",
                    if add { "+" } else { "-" }
                )?;
            }
            part.clear();
        }
        output.flush()?;
    }
    Ok(())
}

pub struct Feed {
    child: Option<Child>,
    retry: Instant,
    pending: Vec<u8>,
}
impl Feed {
    pub fn new() -> Self {
        Self {
            child: None,
            retry: Instant::now(),
            pending: Vec::new(),
        }
    }
    pub fn fd(&self) -> i32 {
        self.child
            .as_ref()
            .and_then(|c| c.stdout.as_ref())
            .map(AsRawFd::as_raw_fd)
            .unwrap_or(-1)
    }
    fn close(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            let _ = child.kill();
            let _ = child.wait();
        }
        self.pending.clear();
    }
    pub fn follow(&mut self, roots: &Roots, steam_active: bool) {
        if !steam_active {
            self.close();
            self.retry = Instant::now();
        } else if self.child.is_none() && Instant::now() >= self.retry {
            self.retry = Instant::now() + Duration::from_secs(30);
            if let Ok(mut cmd) = settings::user_command(roots) {
                self.child = cmd
                    .arg("--steam-log")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .ok();
            }
        }
    }
    pub fn drain(&mut self, scanner: &mut Scanner) {
        let mut buf = [0u8; 8192];
        for _ in 0..4 {
            if self.fd() < 0 || !events::ready(self.fd(), -1, 0).0 {
                break;
            }
            let out = self.child.as_mut().unwrap().stdout.as_mut().unwrap();
            let count = match out.read(&mut buf) {
                Ok(n) if n > 0 => n,
                _ => {
                    self.close();
                    break;
                }
            };
            for part in buf[..count].split_inclusive(|b| *b == b'\n') {
                if self.pending.len() <= 80 {
                    self.pending.extend_from_slice(part);
                }
                if !part.ends_with(b"\n") {
                    continue;
                }
                if self.pending == b"ready\n" {
                    eprintln!("Steam · подключён журнал процессов");
                } else if let Some((add, app, pid, start)) = message(&self.pending) {
                    scanner.report(pid, app, start, add);
                }
                self.pending.clear();
            }
        }
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.close();
    }
}

fn message(line: &[u8]) -> Option<(bool, App, Pid, u64)> {
    if line.len() > 80 {
        return None;
    }
    let mut parts = std::str::from_utf8(line).ok()?.split_ascii_whitespace();
    let add = match parts.next()? {
        "+" => true,
        "-" => false,
        _ => return None,
    };
    let app = number(parts.next()?)?;
    let pid = number(parts.next()?)?;
    let start = parts.next()?.parse().ok()?;
    if parts.next().is_some() || (start == 0) == add {
        return None;
    }
    Some((add, app, pid, start))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filter_records() {
        assert_eq!(
            entry(b"[2026-03-12 11:15:12] AppID 730 adding PID 8124 as a tracked process\n"),
            Some((true, 730, 8124))
        );
        assert_eq!(
            entry(b"[2026-03-12 11:15:12] AppID 730 no longer tracking PID 8124, exit code -1"),
            Some((false, 730, 8124))
        );
        assert!(entry(b"garbage AppID 730 adding PID 8124 as a tracked process").is_none());
        assert!(
            entry(b"[2026-03-12 11:15:12] AppID 0 adding PID 8124 as a tracked process").is_none()
        );
        assert_eq!(message(b"+ 730 8124 1999\n"), Some((true, 730, 8124, 1999)));
        for data in [
            "+ 730 8124 0",
            "+ 0 8124 19",
            "- 730 12 95",
            "+ 730 8124 19 rest",
            "- 730 !!! 0",
        ] {
            assert!(message(data.as_bytes()).is_none());
        }
    }
}
