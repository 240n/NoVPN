//! User-only switch and per-game defaults. No desktop files, network changes,
//! services or polling. A running client keeps its immutable launch snapshot.
use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

const NAME: &str = "steam.conf";
const BAD: &str = "Проверьте файл настроек разделения Steam.";
const STALE: &str = "Настройки изменились. Обновите список.";
const MAX: u64 = 41_100;

#[derive(Default, Debug, PartialEq, Clone)]
pub(super) struct Preference {
    pub enabled: bool,
    pub revision: u64,
    pub games: BTreeMap<u32, Mode>,
}
impl Preference {
    fn options(&self) -> String {
        self.games
            .iter()
            .map(|(k, m)| format!("{k}={}", m.name()))
            .collect::<Vec<_>>()
            .join(" ")
    }
    fn text(&self) -> String {
        format!(
            "v1 {} {}\n{}\n",
            self.revision,
            if self.enabled { "on" } else { "off" },
            self.options()
        )
    }
    fn parse(s: &str) -> Result<Self> {
        let (header, opts) = s.split_once('\n').ok_or_else(|| io::Error::other(BAD))?;
        let parts: Vec<_> = header.split_ascii_whitespace().collect();
        check(
            parts.len() == 3 && parts[0] == "v1" && matches!(parts[2], "on" | "off"),
            BAD,
        )?;
        let revision: u64 = parts[1].parse().map_err(|_| io::Error::other(BAD))?;
        check(revision != 0 && s.len() <= MAX as usize, BAD)?;
        panel::inputs(opts.trim_end())?;
        let item = Self {
            enabled: parts[2] == "on",
            revision,
            games: rules(opts)?,
        };
        check(item.text() == s, BAD)?;
        Ok(item)
    }
    pub fn json(&self) -> Value {
        let games = self
            .games
            .iter()
            .map(|(id, m)| (id.to_string(), m.name()))
            .collect::<BTreeMap<_, _>>();
        json!({"enabled":self.enabled,"revision":self.revision.to_string(),"games":games})
    }
    fn verify(&self, revision: &str) -> Result<()> {
        check(revision == self.revision.to_string(), STALE)
    }
    fn apply(&mut self, args: &[String]) -> Result<()> {
        match args {
            [setting] if setting == "on" || setting == "off" => self.enabled = setting == "on",
            [key] if key == "clear" && self.enabled => self.games.clear(),
            [key, value] if self.enabled => {
                let app = id(key).ok_or_else(|| io::Error::other(BAD))?;
                if value == "default" {
                    self.games.remove(&app);
                } else {
                    let one = rules(&format!("{key}={value}"))?;
                    check(one.len() == 1 && !value.contains(char::is_whitespace), BAD)?;
                    self.games.insert(app, one[&app]);
                }
            }
            _ => return Err(io::Error::other(BAD)),
        }
        panel::inputs(&self.options())
    }
}

fn directory() -> Result<PathBuf> {
    let path = env::var_os("XDG_CONFIG_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or(PathBuf::from(var("HOME")?).join(".config"));
    check(
        path.is_absolute()
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir)),
        BAD,
    )?;
    Ok(path.join("novpn-joy"))
}

fn safe_directory(dir: &Path) -> Result<bool> {
    let meta = match dir.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    check(
        meta.is_dir() && meta.uid() == uid()? && meta.mode() & 0o077 == 0,
        BAD,
    )?;
    Ok(true)
}
fn load(dir: &Path) -> Result<Preference> {
    if !safe_directory(dir)? {
        return Ok(Preference::default());
    }
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o4000)
        .open(dir.join(NAME))
    {
        // O_NOFOLLOW | O_NONBLOCK
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Preference::default()),
        Err(e) => return Err(e),
    };
    let m = file.metadata()?;
    check(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == uid()?
            && m.mode() & 0o077 == 0
            && m.len() <= MAX,
        BAD,
    )?;
    let mut text = String::new();
    file.take(MAX + 1).read_to_string(&mut text)?;
    Preference::parse(&text)
}
pub(super) fn read() -> Result<Preference> {
    load(&directory()?)
}
/// A systemd.path refresh must never replay an older preference over
/// a concurrent toggle. Snapshot and synchronize under the editor lock.
pub(super) fn refresh(explicit: bool) -> Result<()> {
    let dir = directory()?;
    if !safe_directory(&dir)? {
        return Ok(());
    }
    let lock = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o200000)
        .open(&dir)?;
    lock.lock()?;
    let saved = load(&dir)?;
    // A login on a kernel without the optional hooks must not invalidate
    // an existing preference or fail the ordinary NoVPN installation.
    if !explicit && saved.enabled && automatic::status()? == automatic::State::Unsupported {
        return Ok(());
    }
    if explicit || saved.enabled {
        automatic::sync(&saved)?;
    }
    Ok(())
}
fn update(dir: &Path, revision: &str, args: &[String]) -> Result<Preference> {
    // Check input before creating even a new profile directory.
    let before = load(dir)?;
    before.verify(revision)?;
    let mut next = before.clone();
    next.apply(args)?;
    if next == before {
        if safe_directory(dir)? {
            let lock = fs::OpenOptions::new()
                .read(true)
                .custom_flags(0o400000 | 0o200000)
                .open(dir)?;
            lock.lock()?;
            check(load(dir)? == before, STALE)?;
            automatic::sync(&before)?;
        }
        return Ok(before);
    }
    next.revision = before
        .revision
        .checked_add(1)
        .ok_or_else(|| io::Error::other(BAD))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    check(safe_directory(dir)?, BAD)?;
    // Lock the directory inode (stable across atomic file replacement).
    let lock = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o200000)
        .open(dir)?;
    lock.lock()?;
    check(load(dir)? == before, STALE)?;
    let temp = dir.join(format!(
        ".steam-{}-{}",
        process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut out = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    let mut commit = || -> Result<()> {
        out.write_all(next.text().as_bytes())?;
        out.sync_all()?;
        check(load(dir)? == before, STALE)?;
        let confirmed = automatic::sync(&next)?;
        if let Err(e) = fs::rename(&temp, dir.join(NAME)) {
            if confirmed.is_some() {
                automatic::sync(&before)?;
            }
            return Err(e);
        }
        lock.sync_all()
    };
    if let Err(e) = commit() {
        let _ = fs::remove_file(temp);
        return Err(e);
    }
    Ok(next)
}
pub fn command(args: &[String]) -> Result<Value> {
    let entry = match args {
        [] => read()?,
        [revision, actions @ ..] => update(&directory()?, revision, actions)?,
    };
    Ok(json!({"schema":1,"version":env!("CARGO_PKG_VERSION"),"preferences":entry.json()}))
}

pub fn start(revision: &str) -> Result<()> {
    let snapshot = read()?;
    snapshot.verify(revision)?;
    check(snapshot.enabled, "Разделение Steam выключено.")?;
    check(
        !automatic::status()?.available(),
        "Запускайте Steam обычным способом. Автоматический обработчик уже подключён.",
    )?;
    // Enforced NoVPN/ViaVPN rules continue to win when a saved exception
    // becomes obsolete between sessions. Never alter those rules here.
    launch("start", &snapshot.options())
}
