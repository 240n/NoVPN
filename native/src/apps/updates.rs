//! On-demand update review. The privileged socket is read-only here: no
//! requester can supply a PID or signal to it. Only a separate, unprivileged
//! invocation can ask applications in its own reviewed session to exit.
use super::{control, linux, runtime};
use crate::{
    games, invalid,
    json::quote,
    support::{self, PollFd},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    time::{Duration, Instant},
};

const MAX: usize = 512;
const LIMIT: u64 = 512 * 1024;
const CHANGED: &str = "Список запущенных приложений изменился. Проверьте его заново.";
const BUSY: &str = "Остались приложения с активными правилами. Закройте их и повторите обновление.";

fn gone(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(2 | 3))
}
fn birth(stat: &str) -> io::Result<(u32, u64)> {
    // comm may itself include spaces, parentheses and line breaks.
    let mut fields = stat
        .rsplit_once(") ")
        .ok_or_else(invalid)?
        .1
        .split_ascii_whitespace();
    let parent = fields
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(invalid)?;
    let start = fields
        .nth(17)
        .and_then(|v| v.parse().ok())
        .ok_or_else(invalid)?;
    Ok((parent, start))
}
fn identity(user: u32, pid: u32) -> io::Result<Option<(u32, u64, String)>> {
    let dir = format!("/proc/{pid}");
    if fs::metadata(&dir)?.uid() != user {
        return Ok(None);
    }
    let cgroup = fs::read_to_string(format!("{dir}/cgroup"))?;
    let Some(cgroup) = cgroup.trim_end().strip_prefix("0::/") else {
        return Ok(None);
    };
    if !cgroup.starts_with(&format!("user.slice/user-{user}.slice/")) {
        return Ok(None);
    }
    let bytes = fs::read(format!("{dir}/stat"))?;
    let stat = String::from_utf8_lossy(&bytes);
    if stat
        .rsplit_once(") ")
        .is_some_and(|(_, v)| v.starts_with("Z ") || v.starts_with("X "))
    {
        return Ok(None);
    }
    let (parent, start) = birth(&stat)?;
    Ok(Some((parent, start, cgroup.to_owned())))
}
fn members(
    user: u32,
    mut visit: impl FnMut(u32, u32, u64, String) -> io::Result<()>,
) -> io::Result<()> {
    for item in fs::read_dir("/proc")? {
        let item = item?;
        let Some(pid) = item
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let result = identity(user, pid).and_then(|entry| match entry {
            Some((parent, start, cgroup)) => visit(pid, parent, start, cgroup),
            None => Ok(()),
        });
        match result {
            Err(e) if !gone(&e) => return Err(e),
            _ => (),
        }
    }
    Ok(())
}
/// Called with the relevant UID's lock. Only kernel-owned numbers leave this
/// worker. Never expose executable paths, arguments, environments or traffic.
pub(super) fn roles(user: u32, dir: &Path) -> io::Result<String> {
    if !dir.join("tasks").exists() && !runtime::supported() {
        return Ok(String::new());
    }
    let map = linux::get(&dir.join("tasks"))?;
    let mut result = String::new();
    let mut count = 0;
    members(user, |pid, _, start, _| {
        let row = linux::task(&map, pid)?;
        // Both direct DNS policies are the same application role in the UI.
        let shown = |v| {
            if v == super::ROUTED as u32 {
                super::DIRECT as u32
            } else {
                v
            }
        };
        let current = shown(u32::from_ne_bytes(row[0..4].try_into().unwrap()));
        let next = shown(u32::from_ne_bytes(row[4..8].try_into().unwrap()));
        if current == 0 && next == 0 {
            return Ok(());
        }
        // An uncommitted exec might fail. Report its presence for manual
        // review, never authorize a signal using only a pending assignment.
        if current > 7 || next > 7 || count >= MAX {
            return Err(invalid());
        }
        count += 1;
        result.push_str(&format!("{pid} {start} {current} {next}\n"));
        Ok(())
    })?;
    Ok(result)
}
fn scope(cgroup: &str, known: &games::Scopes) -> Option<u32> {
    for (name, (path, _)) in known {
        if cgroup != path
            && !cgroup
                .strip_prefix(path)
                .is_some_and(|s| s.starts_with('/'))
        {
            continue;
        }
        return Some(if name.starts_with("viavpn-") {
            2
        } else if name.starts_with("novpn-torrent-") || path.contains("/novpn-torrent.slice/") {
            3
        } else if path.contains("/novpn.slice/") {
            1
        } else {
            8
        });
    }
    None
}
struct App {
    fd: OwnedFd,
    pid: u32,
    parent: u32,
    cgroup: String,
    start: u64,
    image: (u64, u64),
    title: String,
    role: u32,
    hold: bool,
    child: bool,
}
fn critical(name: &str) -> bool {
    matches!(
        name,
        "" | "init"
            | "sh"
            | "dash"
            | "bash"
            | "fish"
            | "zsh"
            | "systemd"
            | "systemd-run"
            | "dbus-daemon"
            | "dbus-broker"
            | "plasmashell"
            | "ksmserver"
            | "kwin_wayland"
            | "kwin_x11"
            | "gnome-shell"
            | "Xorg"
            | "Xwayland"
            | "sway"
            | "Hyprland"
            | "konsole"
            | "gnome-terminal-server"
            | "sshd"
            | "login"
            | "sudo"
            | "pkexec"
            | "env"
            | "flatpak"
            | "bwrap"
            | "novpn"
            | "viavpn"
            | "joy-boy"
            | "joy-shell"
            | "joy-dns"
    ) || name.starts_with("novpn-")
        || name.starts_with("python")
}
impl App {
    fn running(&self) -> io::Result<bool> {
        Ok(!support::wait(&mut [self.watch()], Duration::ZERO)?)
    }
    fn watch(&self) -> PollFd {
        PollFd {
            fd: self.fd.as_raw_fd(),
            events: 1,
            revents: 0,
        }
    }
    fn unchanged(&self, user: u32) -> io::Result<bool> {
        if !self.running()? {
            return Ok(false);
        }
        let meta = fs::metadata(format!("/proc/{}/exe", self.pid))?;
        Ok((meta.dev(), meta.ino()) == self.image
            && identity(user, self.pid)?.is_some_and(|(p, s, group)| {
                p == self.parent && s == self.start && group == self.cgroup
            }))
    }
    fn line(&self) -> String {
        let token = format!(
            "{}:{}:{}:{}",
            self.start, self.parent, self.image.0, self.image.1
        );
        format!(
            r#"{{"pid":{},"id":"{}","name":{},"role":{},"manual":{},"child":{}}}"#,
            self.pid,
            token,
            quote(&self.title),
            self.role,
            self.hold,
            self.child
        )
    }
}
fn collect(user: u32) -> io::Result<Vec<App>> {
    if user == 0 || user != crate::uid() || user != crate::euid() {
        return Err(invalid());
    }
    let reply = control::exchange(user, "update-roles")?;
    let mut normalized = BTreeMap::new();
    for row in reply.lines() {
        let mut fields = row.split_ascii_whitespace();
        let mut number = || {
            fields
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(invalid)
        };
        let pid = u32::try_from(number()?).map_err(|_| invalid())?;
        let start = number()?;
        let active = number()?;
        let pending = number()?;
        if fields.next().is_some()
            || active > 7
            || pending > 7
            || active + pending == 0
            || normalized.len() >= MAX
        {
            return Err(invalid());
        }
        let role = if active == 0 { pending } else { active };
        normalized.insert((pid, start), (role as u32, pending != 0));
    }
    let scopes = games::update_scopes(user)?;
    if scopes.len() >= 128 {
        return Err(io::Error::other(BUSY));
    }
    let mut apps = Vec::new();
    let mut parents = BTreeMap::new();
    members(user, |pid, parent, start, cgroup| {
        parents.insert(pid, parent);
        let Some((role, ambiguous)) = normalized
            .remove(&(pid, start))
            .or_else(|| scope(&cgroup, &scopes).map(|r| (r, false)))
        else {
            return Ok(());
        };
        if apps.len() >= MAX {
            return Err(io::Error::other(BUSY));
        }
        let fd = linux::pidfd(pid)?;
        let path = format!("/proc/{pid}/exe");
        let (title, image) = match (fs::read_link(&path), fs::metadata(&path)) {
            (Ok(path), Ok(meta)) => {
                let name = path
                    .file_name()
                    .and_then(|x| x.to_str())
                    .unwrap_or_default();
                let clean = name
                    .chars()
                    .filter(|c| {
                        !c.is_control()
                            && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
                    })
                    .collect::<String>();
                (clean, (meta.dev(), meta.ino()))
            }
            _ => ("Недоступный процесс".to_owned(), (0, 0)),
        };
        let hold = ambiguous || image == (0, 0) || critical(&title);
        let record = App {
            fd,
            pid,
            parent,
            cgroup,
            start,
            image,
            title,
            role,
            hold,
            child: false,
        };
        if record.running()? {
            apps.push(record)
        }
        Ok(())
    })?;
    let mut ancestors = BTreeSet::new();
    let mut pid = std::process::id();
    while pid > 1 && ancestors.insert(pid) {
        pid = parents.get(&pid).copied().unwrap_or_default()
    }
    let included: BTreeSet<_> = apps.iter().map(|p| p.pid).collect();
    for p in &mut apps {
        p.child = included.contains(&p.parent);
        if ancestors.contains(&p.pid) {
            p.hold = true
        }
    }
    apps.sort_by_key(|p| (p.child, p.pid));
    Ok(apps)
}
fn review(apps: &[App]) -> String {
    let rows = apps.iter().map(App::line).collect::<Vec<_>>().join(",");
    format!("[{rows}]\n")
}
fn idle(user: u32) -> io::Result<()> {
    if !collect(user)?.is_empty() {
        return Err(io::Error::other(BUSY));
    }
    Ok(())
}
fn finish(user: u32, apps: &[App], timeout: Duration) -> io::Result<()> {
    let mut fds = Vec::new();
    for app in apps {
        if app.hold && !app.child {
            return Err(io::Error::other(BUSY));
        }
        if !app.unchanged(user)? {
            return Err(io::Error::other(CHANGED));
        }
        fds.push(app.watch());
    }
    for app in apps.iter().filter(|p| !p.child) {
        if !app.unchanged(user)? {
            return Err(io::Error::other(CHANGED));
        }
        linux::request_exit(&app.fd)?;
    }
    let deadline = Instant::now() + timeout;
    while !fds.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !support::wait(&mut fds, left)? {
            return Err(io::Error::other(BUSY));
        }
        fds.retain(|fd| fd.revents == 0);
    }
    // A replacement process or a new window always needs a new review.
    idle(user)
}
pub(super) fn client(user: u32, verb: &str) -> io::Result<()> {
    match verb {
        "review-update" => print!("{}", review(&collect(user)?)),
        "check-idle" => idle(user)?,
        "confirm-update" => {
            let mut input = String::new();
            io::stdin().take(LIMIT + 1).read_to_string(&mut input)?;
            let apps = collect(user)?;
            if input.len() > LIMIT as usize || input != review(&apps) {
                return Err(io::Error::other(CHANGED));
            }
            finish(user, &apps, Duration::from_secs(30))?;
        }
        _ => return Err(invalid()),
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_process_start_and_group_boundaries() {
        assert_eq!(
            birth("27 (odd ) name) S 19 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 12345 8192")
                .unwrap(),
            (19, 12345)
        );
        let mut scopes = games::Scopes::new();
        scopes.insert("viavpn-2.scope".into(), ("test/viavpn-2.scope".into(), 42));
        assert_eq!(scope("test/viavpn-2.scope/sub", &scopes), Some(2));
        assert_eq!(scope("test/viavpn-2.scopex", &scopes), None);
        assert!(critical("plasmashell") && critical("python3.14") && !critical("qbittorrent"));
        assert!(birth("bad input").is_err())
    }
}
