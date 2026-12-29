//! Per-user application rules API. systemd starts a tiny worker on demand. Peer
//! credentials select one UID. Requests contain typed path rules, never a
//! UID, PID, cgroup, executable command, BPF program or a network parameter.
//! Incoming paths are opaque map keys. Root never opens a client-supplied path.
use super::{build, linux, publish, DIRECT, MAX_RULES, PATH_CAP, ROUTED, STRICT, VIA};
use crate::{config, euid, invalid, support, uid};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};

const MAX_REPLY: u64 = 160 * 1024;
pub(super) type Book = BTreeMap<PathBuf, i32>;

pub(super) fn mode_name(mode: i32) -> io::Result<&'static str> {
    match mode {
        DIRECT => Ok("direct"),
        VIA => Ok("via"),
        STRICT => Ok("strict"),
        ROUTED => Ok("routed"),
        _ => Err(invalid()),
    }
}
pub(super) fn mode_id(value: &str) -> io::Result<i32> {
    match value {
        "direct" => Ok(DIRECT),
        "via" => Ok(VIA),
        "strict" => Ok(STRICT),
        "routed" => Ok(ROUTED),
        _ => Err(invalid()),
    }
}
pub(super) fn exact(value: &str) -> io::Result<&Path> {
    if !value.starts_with('/')
        || value.len() >= PATH_CAP
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
        || value[1..].split('/').any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(invalid());
    }
    Ok(Path::new(value))
}
pub(super) fn eligible(path: &Path) -> io::Result<()> {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    // A catch-all interpreter rule would label unrelated applications.
    if name.ends_with(".desktop")
        || matches!(
            name,
            "env"
                | "flatpak"
                | "bwrap"
                | "sh"
                | "dash"
                | "bash"
                | "zsh"
                | "fish"
                | "systemd"
                | "systemd-run"
                | "java"
                | "electron"
                | "node"
                | "wine"
                | "wine64"
                | "novpn-core"
                | "novpn-first"
                | "novpn"
                | "viavpn"
        )
        || name
            .strip_prefix("python")
            .is_some_and(|s| s.bytes().all(|c| c.is_ascii_digit() || c == b'.'))
    {
        return Err(io::Error::other(
            "Выберите файл самого приложения. Общая программа запуска затронет и другие приложения.",
        ));
    }
    Ok(())
}
pub(super) fn active(index: &OwnedFd) -> io::Result<Book> {
    let mut result = Book::new();
    for (key, mode) in linux::entries::<{ 4 + PATH_CAP }>(index, MAX_RULES)? {
        let bits = u32::from_ne_bytes(key[..4].try_into().unwrap()) as usize;
        if !bits.is_multiple_of(8) || !(16..=PATH_CAP * 8).contains(&bits) {
            return Err(invalid());
        }
        let end = 3 + bits / 8;
        if key[end] != 0 {
            return Err(invalid());
        }
        let path = exact(std::str::from_utf8(&key[4..end]).map_err(|_| invalid())?)?;
        mode_name(mode as i32)?;
        result.insert(path.to_owned(), mode as i32);
    }
    Ok(result)
}
fn render(map: &Book) -> io::Result<String> {
    let mut data = String::new();
    for (path, &mode) in map {
        data.push_str(mode_name(mode)?);
        data.push('\t');
        data.push_str(path.to_str().ok_or_else(invalid)?);
        data.push('\n');
    }
    Ok(data)
}
pub(super) fn book_path(uid: u32) -> String {
    format!("/etc/novpn-apps/{uid}.paths")
}
fn snapshot(base: &str, body: &str) -> String {
    format!("{}\n{base}{body}", base.len())
}
fn decode(base: &str, raw: &str) -> io::Result<Option<Book>> {
    let (size, rest) = raw.split_once('\n').ok_or_else(invalid)?;
    let size = size.parse::<usize>().map_err(|_| invalid())?;
    if size != base.len() || !rest.starts_with(base) {
        return Ok(None);
    }
    let mut result = Book::new();
    for row in rest[size..].lines() {
        let (mode, key) = row.split_once('\t').ok_or_else(invalid)?;
        let path = exact(key)?;
        eligible(path)?;
        if result.insert(path.to_owned(), mode_id(mode)?).is_some() || result.len() > MAX_RULES {
            return Err(invalid());
        }
    }
    Ok(Some(result))
}
/// Restore only an editor snapshot tied to the exact admin source. An
/// explicit administrative reload supersedes all previous editor entries.
/// Never dereference application paths while restoring a user's snapshot.
pub(super) fn saved(uid: u32, base: &str) -> io::Result<Option<OwnedFd>> {
    let raw = match fs::read_to_string(book_path(uid)) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    decode(base, &raw)?.as_ref().map(build).transpose()
}
fn response(user: u32, dir: &Path, index: &OwnedFd, request: &str) -> io::Result<String> {
    if let Some(raw) = request.strip_prefix("steam-target\t") {
        let path = exact(raw)?;
        let state = if super::split::active(dir)? {
            let profile = super::split::Profile::parse(&super::split::stored(user)?)?;
            let key = format!("{}\0", path.display());
            profile.keys.get(&key) == Some(&super::split::CLIENT)
        } else {
            false
        };
        return Ok(super::split::status(state));
    }
    if request == "steam-network" {
        return Ok(format!("{}\n", super::preferred::generation()?));
    }
    if let Some(data) = request.strip_prefix("steam-prefer\t") {
        return super::preferred::save(user, data);
    }
    if request == "steam-forget" {
        super::preferred::clear(user)?;
        return Ok("cleared\n".into());
    }
    if matches!(request, "steam-stats" | "steam-denials") {
        if !super::split::active(dir)? {
            return Err(io::Error::other("Разделение Steam выключено."));
        }
        return super::dataplane::statistics(user, request == "steam-denials");
    }
    if matches!(request, "steam-state" | "steam-overview") {
        let active = super::split::active(dir)?;
        let state = if active && !super::dataplane::initialized(dir)? {
            "waiting\n".into()
        } else if active && !super::dataplane::complete(dir)? {
            "degraded\n".into()
        } else if active && !super::resolver::running(user)? {
            "dns-down\n".into()
        } else {
            super::split::status(active)
        };
        if request == "steam-overview" {
            return Ok(format!(
                "{} {}\n",
                state.trim_end(),
                super::preferred::remaining(user)
            ));
        }
        return Ok(state);
    }
    if let Some(text) = request.strip_prefix("steam-sync\n") {
        return super::split::publish(user, dir, text, false);
    }
    let (_, live) = super::current(dir, index)?.ok_or_else(invalid)?;
    let mut map = active(&live)?;
    if request == "verify" {
        // A read-only check for the editor. It must not publish the book,
        // repair missing links, switch the active index, or launch a client.
        super::desktop::ready(user, dir, &map, true)?;
        return render(&map);
    }
    let batch = request.strip_prefix("batch\n");
    if let Some(changes) = batch {
        super::desktop::apply_patch(&mut map, changes, false)?;
        super::desktop::ready(user, dir, &map, false)?;
    } else if request != "list" {
        let (op, raw) = request.split_once('\t').ok_or_else(invalid)?;
        let path = exact(raw)?;
        if op == "remove" {
            if map.remove(path).is_none() {
                return Err(io::Error::other("Такого правила нет."));
            }
        } else {
            eligible(path)?;
            map.insert(path.to_owned(), mode_id(op)?);
        }
    }
    if request != "list" {
        if super::split::active(dir)? {
            super::split::Profile::parse(&super::split::stored(user)?)?.check(&map)?;
        }
        let next = build(&map)?;
        let base = super::source(user)?;
        let path = book_path(user);
        support::store(&path, &snapshot(&base, &render(&map)?), 0o600)?;
        let switched = publish(user, dir, index, &next);
        let verified = switched.is_ok();
        if let Err(e) = switched.and_then(|()| {
            if batch.is_some() {
                super::desktop::ready(user, dir, &map, true)?;
                let (_, new) = super::current(dir, index)?.ok_or_else(invalid)?;
                if active(&new)? != map {
                    return Err(invalid());
                }
            }
            Ok(())
        }) {
            let undo = if verified {
                publish(user, dir, index, &live)
            } else {
                Ok(())
            };
            support::store(&path, &snapshot(&base, &render(&active(&live)?)?), 0o600)?;
            undo?;
            return Err(e);
        }
    }
    render(&map)
}
fn request(conn: &mut UnixStream, user: u32, dir: &Path) -> io::Result<String> {
    support::peer(conn, user)?;
    conn.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut text = String::new();
    let limit = super::split::MAX + 11;
    conn.take((limit + 1) as u64).read_to_string(&mut text)?;
    if text.len() > limit
        || (text.len() > 280 && !text.starts_with("steam-sync\n") && !text.starts_with("batch\n"))
    {
        return Err(invalid());
    }
    let _lock = super::lock(user)?;
    if text == "update-roles" {
        return super::updates::roles(user, dir);
    }
    if !dir.join("index").exists() && !super::runtime::supported() {
        if text == "steam-sync\noff\n" && super::runtime::installed() {
            return super::split::disable_unavailable(user);
        }
        if text == "steam-overview" {
            return Ok("unsupported 0\n".into());
        }
        if text == "steam-state" || text.starts_with("steam-sync\n") {
            return Ok("unsupported\n".into());
        }
        if text.starts_with("steam-target\t") {
            return Ok("off\n".into());
        }
        return Err(io::Error::other("BPF LSM не активен."));
    }
    let fd = linux::get(&dir.join("index"))?;
    response(user, dir, &fd, &text)
}
pub(super) fn serve(user: u32, dir: &Path) -> io::Result<()> {
    let listener = support::listener()?;
    let mut poll = [support::PollFd {
        fd: listener.as_raw_fd(),
        events: 1,
        revents: 0,
    }];
    while support::wait(&mut poll, Duration::from_millis(450))? {
        let (mut client, _) = listener.accept()?;
        client.set_nonblocking(false)?;
        client.set_write_timeout(Some(Duration::from_secs(2)))?;
        let reply = match request(&mut client, user, dir) {
            Ok(data) => format!("OK\n{data}"),
            Err(e) => format!("ERR\n{e}\n"),
        };
        let _ = client.write_all(reply.as_bytes());
    }
    Ok(())
}
pub(super) fn normalized(path: &str) -> io::Result<String> {
    let target = fs::canonicalize(path)?;
    let m = target.metadata()?;
    if !m.is_file() || m.mode() & 0o111 == 0 || m.mode() & 0o6000 != 0 {
        return Err(io::Error::other(
            "Выберите исполняемый файл без setuid или setgid.",
        ));
    }
    let raw = target.to_str().ok_or_else(invalid)?;
    eligible(exact(raw)?)?;
    Ok(raw.to_owned())
}
pub(crate) fn client(args: &[OsString]) -> io::Result<()> {
    let user = uid();
    if user == 0 || euid() != user {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let strings = args
        .iter()
        .map(|s| s.to_str().ok_or_else(invalid))
        .collect::<io::Result<Vec<_>>>()?;
    let msg = match strings.as_slice() {
        ["review-update" | "confirm-update" | "check-idle"] => {
            if !super::runtime::installed() {
                return Err(invalid());
            }
            return super::updates::client(user, strings[0]);
        }
        [] | ["list"] => "list".to_owned(),
        ["verify"] => "verify".to_owned(),
        ["desktop-plan"] => return super::desktop::client_plan(),
        ["restore-match"] => return super::desktop::restore::check(),
        ["batch"] => {
            let mut rows = String::new();
            io::stdin()
                .take((super::split::MAX + 1) as u64)
                .read_to_string(&mut rows)?;
            super::desktop::apply_patch(&mut Book::new(), &rows, true)?;
            format!("batch\n{rows}")
        }
        ["steam-state"] => "steam-state".into(),
        ["steam-stats"] => "steam-stats".into(),
        ["steam-denials"] => "steam-denials".into(),
        ["steam-network"] => "steam-network".into(),
        ["steam-overview"] => "steam-overview".into(),
        ["steam-forget"] => "steam-forget".into(),
        ["steam-prefer"] => {
            let mut keys = String::new();
            let limit = super::preferred::INPUT_LIMIT;
            io::stdin()
                .take(limit as u64 + 1)
                .read_to_string(&mut keys)?;
            if keys.len() > limit {
                return Err(invalid());
            }
            format!("steam-prefer\t{keys}")
        }
        ["steam-sync"] => {
            let mut profile = String::new();
            io::stdin()
                .take(super::split::MAX as u64 + 1)
                .read_to_string(&mut profile)?;
            super::split::Profile::parse(&profile)?;
            format!("steam-sync\n{profile}")
        }
        ["inspect", path] => {
            println!("{}", normalized(path)?);
            return Ok(());
        }
        ["remove", path] => {
            exact(path)?;
            format!("remove\t{path}")
        }
        [op, path] => {
            mode_id(op)?;
            format!("{op}\t{}", normalized(path)?)
        }
        _ => return Err(invalid()),
    };
    print!("{}", exchange(user, &msg)?);
    Ok(())
}
/// Old novpn Steam shortcuts may still set STEAM_GAME_LAUNCH_SHELL,
/// novpn.slice and per-game "first" wrappers. Only skip those steps if
/// the kernel overlay owns this exact executable in the user's session.
pub(crate) fn managed_steam(exe: &std::ffi::OsStr) -> io::Result<bool> {
    let user = uid();
    if user == 0
        || user != euid()
        || !Path::new(&format!("{}/apps-{user}.sock", config::RUN)).exists()
        || (!super::lab()? && !super::runtime::installed())
    {
        return Ok(false);
    }
    let path = Path::new(exe);
    let absolute = if path.components().count() > 1 {
        path.to_owned()
    } else {
        let path_var = std::env::var_os("PATH").unwrap_or_default();
        let Some(found) = std::env::split_paths(&path_var)
            .map(|p| p.join(exe))
            .find(|p| {
                p.metadata()
                    .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
            })
        else {
            return Ok(false);
        };
        found
    };
    let Some(name) = absolute.to_str() else {
        return Ok(false);
    };
    let Ok(normal) = normalized(name) else {
        return Ok(false);
    };
    Ok(exchange(user, &format!("steam-target\t{normal}"))? == "on\n")
}
pub(super) fn exchange(user: u32, msg: &str) -> io::Result<String> {
    let path = format!("{}/apps-{user}.sock", config::RUN);
    let st = fs::symlink_metadata(&path)
        .map_err(|_| io::Error::other("Обработчик приложений не включён в этой сессии."))?;
    if !st.file_type().is_socket() || st.uid() != user || st.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let mut conn = UnixStream::connect(&path)?;
    // systemd owns the listening descriptor. No fallback to a user process.
    support::peer(&conn, 0)?;
    conn.set_read_timeout(Some(Duration::from_secs(5)))?;
    conn.set_write_timeout(Some(Duration::from_secs(2)))?;
    conn.write_all(msg.as_bytes())?;
    conn.shutdown(Shutdown::Write)?;
    let mut result = String::new();
    conn.take(MAX_REPLY + 1).read_to_string(&mut result)?;
    if result.len() > MAX_REPLY as usize {
        return Err(invalid());
    }
    if let Some(err) = result.strip_prefix("ERR\n") {
        return Err(io::Error::other(err.trim().to_owned()));
    }
    Ok(result.strip_prefix("OK\n").ok_or_else(invalid)?.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persistence_is_tied_to_admin_source() {
        let raw = snapshot("direct\t/a\n", "via\t/b\n");
        assert!(decode("direct\t/c\n", &raw).unwrap().is_none());
        assert_eq!(
            decode("direct\t/a\n", &raw).unwrap().unwrap()[Path::new("/b")],
            VIA
        );
        assert!(decode("", &snapshot("", "direct\t/../../bad\n")).is_err());
    }
    #[test]
    fn no_partial_paths_or_shared_runners() {
        for bad in [
            "app", "/", "/x/..", "/a/./b", "/x//b", "/a\nb", "/a\tb", "/bin/",
        ] {
            assert!(exact(bad).is_err())
        }
        assert!(exact("/opt/Клиент 1/start").is_ok());
        assert!(eligible(Path::new("/usr/bin/python3.14")).is_err());
        assert!(eligible(Path::new("/usr/bin/env")).is_err());
        assert!(eligible(Path::new("/usr/bin/qbittorrent")).is_ok());
    }
}
