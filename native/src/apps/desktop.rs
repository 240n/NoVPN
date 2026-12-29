//! Only typed map keys cross the privilege boundary. Launch commands and
//! executable metadata are resolved in the unprivileged client, never as root.
use super::{
    control::{self, Book},
    linux, DIRECT, ROUTED, STRICT,
};
use crate::invalid;
use std::{
    collections::BTreeSet,
    env, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
mod plan;
pub(super) mod restore;
pub(in crate::apps) use plan::client_plan;

fn conflict() -> io::Error {
    io::Error::other("Правила изменились. Обновите список приложений и повторите выбор.")
}
fn optional(s: &str) -> io::Result<Option<i32>> {
    if s == "-" {
        Ok(None)
    } else {
        control::mode_id(s).map(Some)
    }
}

/// Compare every previous value, including empty slots, under the same UID lock.
/// Validate the entire candidate before swapping it. Never dereference user
/// paths on the privileged side.
pub(super) fn apply_patch(book: &mut Book, raw: &str, client: bool) -> io::Result<()> {
    if raw.is_empty() || !raw.ends_with('\n') || raw.len() > super::split::MAX || raw.contains('\r')
    {
        return Err(invalid());
    }
    let mut keys = BTreeSet::new();
    let mut next = book.clone();
    for row in raw.lines() {
        let mut words = row.split('\t');
        let old = optional(words.next().ok_or_else(invalid)?)?;
        let new = optional(words.next().ok_or_else(invalid)?)?;
        let name = words.next().ok_or_else(invalid)?;
        let path = control::exact(name)?;
        control::eligible(path)?;
        if words.next().is_some()
            || !keys.insert(path)
            || keys.len() > 2 * super::MAX_RULES
            || (old.is_none() && new.is_none())
        {
            return Err(invalid());
        }
        if client {
            if new.is_some() && control::normalized(name)? != name {
                return Err(conflict());
            }
            continue;
        }
        if book.get(path).copied() != old {
            return Err(conflict());
        }
        if let Some(mode) = new {
            next.insert(path.to_owned(), mode);
        } else {
            next.remove(path);
        }
    }
    if next.len() > super::MAX_RULES {
        return Err(io::Error::other("Слишком много правил приложений."));
    }
    *book = next;
    Ok(())
}

pub(super) fn ready(user: u32, dir: &Path, book: &Book, after: bool) -> io::Result<()> {
    let identity = linux::get(&dir.join("group"))?;
    let actual = linux::lookup::<8>(&identity, &0u32.to_ne_bytes())?;
    if u64::from_ne_bytes(actual) != super::group(user).metadata()?.ino() {
        return Err(conflict());
    }
    for name in super::BASIC {
        linux::get(&dir.join(name))?;
    }
    if book
        .values()
        .any(|m| matches!(*m, STRICT | ROUTED | DIRECT))
    {
        let current = linux::lookup::<8>(&linux::get(&dir.join("device"))?, &0u32.to_ne_bytes())?;
        if current != super::live_route()? || u64::from_le_bytes(current) >> 32 == 0 {
            return Err(io::Error::other(
                "Прямой маршрут не подтверждён. Ярлыки сохранены.",
            ));
        }
        if book.values().any(|m| *m == STRICT) {
            if u64::from_le_bytes(current) & 0x7fff_ffff == 0 {
                return Err(io::Error::other(
                    "Нет проверенного адаптера для торрентов. Ярлыки сохранены.",
                ));
            }
            if after {
                for name in super::STRICT_PINS {
                    linux::get(&dir.join(name))?;
                }
            }
        }
        if after && book.values().any(|m| *m == ROUTED) {
            linux::get(&dir.join("nv_direct_dns"))?;
        }
    }
    Ok(())
}

// The Exec field is data, never shell input. Only the unambiguous desktop
// entry subset is used. An unsupported desktop action keeps the wrapper.
fn words(line: &str) -> Option<Vec<String>> {
    if line.len() > 8192 || line.chars().any(char::is_control) {
        return None;
    }
    let mut out = Vec::new();
    let mut word = String::new();
    let mut chars = line.chars();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' => {
                let ch = chars.next()?;
                if !matches!(ch, ' ' | '"' | '\\' | '$' | '\x60') {
                    return None;
                }
                word.push(ch)
            }
            ' ' if !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            '$' | '\x60' | '\'' | '|' | ';' | '&' | '<' | '>' if !quoted => return None,
            _ => word.push(c),
        }
    }
    if quoted {
        return None;
    }
    if !word.is_empty() {
        out.push(word)
    }
    Some(out)
}
fn command(line: &str) -> Option<String> {
    let args = words(line)?;
    let mut iter = args.iter();
    let mut name = iter.next()?;
    if matches!(name.as_str(), "env" | "/usr/bin/env" | "/bin/env") {
        loop {
            let item = iter.next()?;
            if let Some((key, _)) = item.split_once('=') {
                if key.is_empty()
                    || key == "PATH"
                    || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    return None;
                }
                continue;
            }
            name = item;
            break;
        }
    }
    if name.starts_with(['-', '~'])
        || name.contains(['%', '$', '\x60', '='])
        || (!name.starts_with('/') && name.contains('/'))
    {
        return None;
    }
    if iter.any(|arg| {
        arg.starts_with("--app-id=")
            || arg.starts_with("--app=")
            || arg.starts_with("steam://rungameid/")
    }) {
        return None;
    }
    Some(name.clone())
}

fn program(raw: &str) -> Option<String> {
    let name = Path::new(raw);
    let absolute = if name.is_absolute() {
        name.to_owned()
    } else {
        env::split_paths(&env::var_os("PATH")?)
            .filter(|d| d.is_absolute())
            .map(|dir| dir.join(name))
            .find(|p| {
                p.metadata()
                    .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
            })?
    };
    let path = control::normalized(absolute.to_str()?).ok()?;
    let base = Path::new(&path).file_name()?.to_str()?;
    if matches!(
        base,
        "snap"
            | "flatpak-spawn"
            | "gtk-launch"
            | "gio"
            | "xdg-open"
            | "xdg-email"
            | "perl"
            | "ruby"
            | "php"
            | "lua"
            | "wish"
            | "mono"
            | "dotnet"
            | "open"
            | "nohup"
            | "appimage-run"
            | "busybox"
            | "pkexec"
            | "sudo"
            | "kdesu"
            | "kstart"
            | "dbus-run-session"
            | "dbus-launch"
            | "xterm"
            | "konsole"
            | "gnome-terminal"
            | "alacritty"
            | "kitty"
            | "foot"
            | "xfce4-terminal"
            | "wayland-session"
            | "ksmserver"
            | "kwin_wayland"
            | "plasmashell"
            | "gnome-shell"
            | "wine-preloader"
            | "wineserver"
            | "wine64-preloader"
            | "proton"
            | "umu-run"
            | "javaw"
            | "bash-static"
            | "archlinux-java"
            | "steam-run"
            | "envsubst"
            | "gapplication"
            | "kde-open"
            | "kde-open5"
            | "kde-open6"
    ) || [
        "electron", "node", "python", "pypy", "ruby", "perl", "lua", "java", "wine",
    ]
    .iter()
    .any(|s| {
        base.strip_prefix(s).is_some_and(|suffix| {
            suffix
                .bytes()
                .all(|v| v.is_ascii_digit() || matches!(v, b'.' | b'-'))
        })
    }) {
        return None;
    }
    Some(path)
}
type Paths = BTreeSet<String>;
fn targets(line: &str) -> Option<Paths> {
    let token = command(line)?;
    let main = program(&token)?;
    let mut out = Paths::from([main.clone()]);
    let mut add = |p: &str| {
        // Never follow a changed helper link into an unrelated executable.
        // Known canonical Steam script targets are listed separately below.
        if let Some(real) = program(p).filter(|target| target == p) {
            out.insert(real);
        }
    };
    // Only known installation layouts, never a basename match, glob or
    // evaluation of a script. exec hooks also see a #! file before its interpreter.
    match main.as_str() {
        "/opt/Pinokio/pinokio" | "/opt/Pinokio/pinokio-bin" => {
            add("/opt/Pinokio/pinokio");
            add("/opt/Pinokio/pinokio-bin");
        }
        "/usr/bin/lm-studio" | "/opt/LM-Studio/lm-studio" => {
            add("/usr/bin/lm-studio");
            add("/opt/LM-Studio/lm-studio");
        }
        "/usr/bin/steam"
        | "/usr/bin/steam-runtime"
        | "/usr/bin/steam-native"
        | "/usr/lib/steam/bin_steam.sh"
        | "/usr/lib/steam/steam" => {
            for path in [
                "/usr/bin/steam",
                "/usr/bin/steam-runtime",
                "/usr/bin/steam-native",
                "/usr/lib/steam/steam",
                "/usr/lib/steam/bin_steam.sh",
            ] {
                add(path);
            }
            if let Some(home) = env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
            {
                for base in [".local/share/Steam", ".steam/steam", ".steam/root"] {
                    let Ok(root) = std::fs::canonicalize(home.join(base)) else {
                        continue;
                    };
                    if !root.starts_with(&home) || root == home {
                        continue;
                    }
                    for exe in ["steam.sh", "ubuntu12_32/steam", "ubuntu12_64/steam"] {
                        let p = root.join(exe);
                        if let Some(path) = p.to_str().and_then(program) {
                            if Path::new(&path) == p {
                                out.insert(path);
                            }
                        }
                    }
                }
            }
        }
        _ => (),
    }
    Some(out)
}
#[cfg(test)]
mod tests {
    use super::super::VIA;
    use super::*;
    #[test]
    fn exec_is_only_parsed() {
        assert_eq!(
            command(r#"env LANG=ru_RU "/opt/My App/client" %U"#).as_deref(),
            Some("/opt/My App/client")
        );
        for bad in [
            "/path/%u",
            "app;other",
            "env PATH=/x app",
            "bin/relative",
            r#""a"#,
            "app --app-id=123",
            "app $(evil)",
        ] {
            assert!(command(bad).is_none(), "{bad}");
        }
        for bad in ["/bin/bash", "/usr/bin/env", "/usr/bin/python3"] {
            assert!(targets(bad).is_none());
        }
    }
    #[test]
    fn cas_is_atomic() {
        let original = Book::from([("/app".into(), STRICT), ("/via".into(), VIA)]);
        for raw in [
            "strict\trouted\t/app\n-\tstrict\t/via\n",
            "strict\t-\t/app\n-\tvia\t/app\n",
            "-\tdirect\t/bin/bash\n",
            "-\trouted\t/../app\n",
            "-\tbad\t/a\n",
            "-\t-\t/app\n",
            "strict\tvia\t/app",
        ] {
            let mut b = original.clone();
            assert!(apply_patch(&mut b, raw, false).is_err());
            assert_eq!(b, original);
        }
        let mut b = original;
        apply_patch(&mut b, "strict\t-\t/app\n-\trouted\t/new\n", false).unwrap();
        assert_eq!(
            b,
            Book::from([("/new".into(), ROUTED), ("/via".into(), VIA)])
        );
    }
}
