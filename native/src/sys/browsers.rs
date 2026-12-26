//! Per-user, one-shot checks for native direct launches. Registration is
//! diagnostic only. It never grants privileges or changes a routing decision.
use crate::{chromium, config, euid, games, groups::number, invalid, json::quote, torrent, uid};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_APPS: usize = 64;
const DIRECT: &str = "novpn.slice";
const SYSTEM: &str = "novpn.slice/novpn-systemdns.slice";

#[derive(Debug)]
struct Record {
    pid: u32,
    start: u64,
    folder: &'static str,
    scope: String,
}

impl Record {
    fn parse(name: &str) -> Option<Self> {
        let mut fields = name.splitn(4, '.');
        let pid = number(fields.next()?)?;
        let start = fields.next()?.parse::<u64>().ok()?;
        let mode = fields.next()?;
        let scope = fields.next()?;
        let browser = chromium::unit_pid(scope) == Some(pid);
        let folder = match mode {
            "d" | "s" if browser || scope == format!("novpn-{pid}.scope") => {
                if mode == "d" {
                    DIRECT
                } else {
                    SYSTEM
                }
            }
            "t" if torrent::scope(scope) => DIRECT,
            "t" if browser => torrent::BROWSER_SLICE,
            _ => return None,
        };
        (start > 0).then(|| Self {
            pid,
            start,
            folder,
            scope: scope.to_owned(),
        })
    }
    fn strict(&self) -> bool {
        self.folder == torrent::BROWSER_SLICE || torrent::scope(&self.scope)
    }
    fn matches(&self, group: &str) -> bool {
        // A strict launch needs the exact protected group, never just a
        // neighbouring direct group. Regular direct children may be nested.
        if self.strict() {
            let expected = format!("{}/{}", self.folder, self.scope);
            group == expected
                || group
                    .strip_prefix(&expected)
                    .is_some_and(|p| p.starts_with('/'))
        } else {
            group.starts_with("novpn.slice/")
        }
    }
}

fn directory(user: u32) -> io::Result<PathBuf> {
    if user == 0 || user != euid() {
        return Err(invalid());
    }
    let base = PathBuf::from(format!("/run/user/{user}"));
    let private = |p: &Path| -> io::Result<()> {
        let m = p.symlink_metadata()?;
        if m.is_dir() && m.uid() == user && m.mode() & 0o077 == 0 {
            Ok(())
        } else {
            Err(invalid())
        }
    };
    private(&base)?;
    let dir = base.join("novpn-browsers");
    if !dir.try_exists()? {
        let _ = fs::DirBuilder::new().mode(0o700).create(&dir);
    }
    private(&dir)?;
    Ok(dir)
}

fn identity(task: &Path, user: u32) -> Option<(u32, u64)> {
    if task.metadata().ok()?.uid() != user {
        return None;
    }
    let stat = fs::read_to_string(task.join("stat")).ok()?;
    let mut fields = stat.rsplit_once(") ")?.1.split_ascii_whitespace();
    if fields.next()? == "Z" {
        return None;
    }
    let ppid = fields.next()?.parse().ok()?;
    Some((ppid, fields.nth(17)?.parse().ok()?))
}

fn records(dir: &Path, proc_dir: &Path, user: u32) -> io::Result<Vec<Record>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(dir)?.take(2 * MAX_APPS).flatten() {
        let Some(record) = entry.file_name().to_str().and_then(Record::parse) else {
            continue;
        };
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let task = proc_dir.join(record.pid.to_string());
        if identity(&task, user).is_some_and(|(_, start)| start == record.start) {
            result.push(record);
        } else if entry
            .metadata()
            .is_ok_and(|m| m.len() == 0 && m.uid() == user)
        {
            // Only our empty, well-formed records. No symlink traversal.
            let _ = fs::remove_file(entry.path());
        }
        if result.len() >= MAX_APPS {
            break;
        }
    }
    Ok(result)
}

// There is no per-application daemon. A zero-byte record wakes the manager's
// directory watch. No path, argv, credentials or URLs are written to disk.
fn register(mode: char, scope: &str) -> io::Result<()> {
    let user = uid();
    let dir = directory(user)?;
    let pid = std::process::id();
    let (_, start) = identity(Path::new("/proc/self"), user).ok_or_else(invalid)?;
    let name = format!("{pid}.{start}.{mode}.{scope}");
    Record::parse(&name).ok_or_else(invalid)?;
    if records(&dir, Path::new("/proc"), user)?.len() < MAX_APPS {
        File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(dir.join(name))?;
    }
    Ok(())
}

pub(super) fn direct(unit: &str, system: bool) {
    if let Some(name) = unit.strip_prefix("--unit=") {
        let scope = if name.ends_with(".scope") {
            name.to_owned()
        } else {
            format!("{name}.scope")
        };
        let _ = register(if system { 's' } else { 'd' }, &scope);
    }
}

pub(super) fn strict() {
    if let Ok(group) = fs::read_to_string("/proc/self/cgroup") {
        if let Some((_, name)) = group.trim_end().rsplit_once('/') {
            let _ = register('t', name);
        }
    }
}

fn group(task: &Path, user: u32) -> Option<String> {
    let raw = fs::read_to_string(task.join("cgroup")).ok()?;
    let path = raw.lines().find_map(|s| s.strip_prefix("0::/"))?;
    let prefix = format!("{}/", config::session(user));
    Some(path.strip_prefix(&prefix).unwrap_or("outside").to_string())
}

fn network_service(task: &Path) -> bool {
    let mut argv = Vec::new();
    let Ok(file) = File::open(task.join("cmdline")) else {
        return false;
    };
    if file.take(16384).read_to_end(&mut argv).is_err() {
        return false;
    }
    argv.split(|b| *b == 0).any(|arg| {
        matches!(
            arg,
            b"--utility-sub-type=network.mojom.NetworkService" | b"--type=network-service"
        )
    })
}

// Inspect only descendants of this launch. Never enumerate all of /proc or
// read anyone's environment. ViaVPN deliberately starts a separate tree.
fn escaped_child(record: &Record, user: u32, proc_dir: &Path) -> Option<u32> {
    let mut queue = vec![(record.pid, record.start, 0)];
    let mut tasks = 512usize;
    let mut visited = BTreeSet::from([record.pid]);
    while let Some((parent, since, depth)) = queue.pop() {
        let root = proc_dir.join(parent.to_string());
        if depth >= 6 || !identity(&root, user).is_some_and(|(_, s)| s == since) {
            continue;
        }
        for thread in fs::read_dir(root.join("task"))
            .into_iter()
            .flatten()
            .flatten()
        {
            tasks = tasks.checked_sub(1)?;
            let Ok(children) = fs::read_to_string(thread.path().join("children")) else {
                continue;
            };
            for pid in children.split_ascii_whitespace().filter_map(number) {
                if visited.len() >= 128 {
                    return None;
                }
                if !visited.insert(pid) {
                    continue;
                }
                let task = proc_dir.join(pid.to_string());
                let Some((ppid, start)) = identity(&task, user) else {
                    continue;
                };
                if ppid != parent || start < since {
                    continue;
                }
                let Some(path) = group(&task, user) else {
                    continue;
                };
                if path.starts_with("app.slice/viavpn-") {
                    continue;
                }
                if !record.matches(&path)
                    && network_service(&task)
                    && identity(&task, user) == Some((parent, start))
                    && group(&task, user).as_deref() == Some(&path)
                {
                    return Some(pid);
                }
                queue.push((pid, start, depth + 1));
            }
        }
    }
    None
}

#[derive(Default)]
struct Cache {
    known: BTreeSet<String>,
    fresh: BTreeMap<String, (String, String)>,
}

impl Cache {
    fn versions(&mut self, task: &Path, browser: bool) -> (String, String, String) {
        let inspect = || -> io::Result<_> {
            let f = File::open(task.join("exe"))?;
            let st = f.metadata()?;
            if !st.is_file() {
                return Err(invalid());
            }
            let key = format!(
                "{}-{}-{}-{}-{}-{}",
                st.dev(),
                st.ino(),
                st.len(),
                st.ctime(),
                st.ctime_nsec(),
                u8::from(browser)
            );
            Ok((f, key))
        };
        let Ok((file, key)) = inspect() else {
            return Default::default();
        };
        if self.known.contains(&key) {
            return (key, String::new(), String::new());
        }
        if !self.fresh.contains_key(&key) {
            if self.fresh.len() >= 8 {
                return Default::default();
            }
            let Ok(versions) = crate::engine::detect(file, browser) else {
                return Default::default();
            };
            self.fresh.insert(key.clone(), versions);
        }
        let (chrome, electron) = self.fresh[&key].clone();
        (key, chrome, electron)
    }
}

fn inspect(record: &Record, user: u32, proc_dir: &Path, cache: &mut Cache) -> Option<String> {
    let task = proc_dir.join(record.pid.to_string());
    let live = || identity(&task, user).is_some_and(|(_, s)| s == record.start);
    if !live() {
        return None;
    }
    let name = games::clean(&fs::read_to_string(task.join("comm")).ok()?)?;
    if matches!(name.as_str(), "systemd-run" | "novpn-core" | "bwrap") {
        return None;
    }
    let path = group(&task, user)?;
    if path.starts_with("app.slice/viavpn-") {
        return None;
    }
    let browser = chromium::unit_pid(&record.scope).is_some();
    let (key, chrome, electron) = cache.versions(&task, browser);
    let escaped = if !record.matches(&path) {
        record.pid
    } else {
        escaped_child(record, user, proc_dir).unwrap_or_default()
    };
    if !live() || group(&task, user)? != path {
        return None;
    }
    Some(format!(
        r#"{{"pid":{},"start":"{}","scope":{},"name":{},"strict":{},"file":{},"chrome":{},"electron":{},"escaped":{}}}"#,
        record.pid,
        record.start,
        quote(&record.scope),
        quote(&name),
        record.strict(),
        quote(&key),
        quote(&chrome),
        quote(&electron),
        escaped
    ))
}

pub(super) fn report(known: &[&str]) -> io::Result<()> {
    let user = uid();
    let dir = directory(user)?;
    let mut cache = Cache::default();
    cache
        .known
        .extend(known.iter().take(MAX_APPS).map(|s| s.to_string()));
    let proc_dir = Path::new("/proc");
    let rows = records(&dir, proc_dir, user)?
        .iter()
        .filter_map(|record| inspect(record, user, proc_dir, &mut cache))
        .collect::<Vec<_>>();
    println!("[{}]", rows.join(","));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn bounded_intents_and_strict_membership() {
        let rec = Record::parse("152.32.s.novpn-152.scope").unwrap();
        assert!(rec.matches("novpn.slice/novpn-systemdns.slice/novpn-152.scope"));
        assert!(!rec.matches("app.slice/app-test-152.scope"));
        assert!(!rec.matches("other/novpn.slice/novpn-152.scope"));
        let strict = Record::parse("152.32.t.app-org.example.App-152.scope").unwrap();
        let correct = "novpn.slice/novpn-torrent.slice/app-org.example.App-152.scope";
        assert!(strict.strict() && strict.matches(correct));
        assert!(strict.matches(&format!("{correct}/child")));
        assert!(!strict.matches(&format!("{correct}x")));
        assert!(!strict.matches("novpn.slice/app-org.example.App-152.scope"));
        assert!(!strict.matches("novpn.slice/novpn-torrent.slice/app-org.example.App-42.scope"));
        assert!(
            Record::parse("117.315.t.novpn-torrent-abcd1234abcd1234.scope")
                .unwrap()
                .strict()
        );
        for malformed in [
            "0.12.d.novpn-0.scope",
            "152.0.s.novpn-152.scope",
            "1.1.s.novpn-2.scope",
            "152.12.d.app-foo-151.scope",
            "152.12.t.novpn-152.scope",
            "152.12.d.../test.scope",
            "152.12.d.viavpn-152.scope",
            "1.2.s.app-org.example.App-1.scope/child",
        ] {
            assert!(Record::parse(malformed).is_none(), "{malformed}");
        }
    }

    #[test]
    fn pid_reuse_cleanup_and_escape_evidence() {
        let base = std::env::temp_dir().join(format!("novpn-browser-test-{}", std::process::id()));
        fs::create_dir(&base).unwrap();
        let proc = base.join("proc");
        let dir = base.join("records");
        fs::create_dir(&dir).unwrap();
        let user = uid();
        let set = |pid: u32, parent: u32, start: u64, group: &str| {
            let path = proc.join(pid.to_string());
            fs::create_dir_all(path.join(format!("task/{pid}"))).unwrap();
            fs::write(
                path.join("stat"),
                format!("{pid} (Some) name) S {parent} {}{start} 0", "0 ".repeat(17)),
            )
            .unwrap();
            fs::write(
                path.join("cgroup"),
                format!("0::/{}/{group}\n", config::session(user)),
            )
            .unwrap();
            fs::write(path.join("comm"), "Browser\n").unwrap();
        };
        let path = "novpn.slice/novpn-42.scope";
        set(42, 1, 100, path);
        let rec = "42.100.d.novpn-42.scope";
        fs::write(dir.join(rec), []).unwrap();
        fs::write(dir.join("unrelated"), []).unwrap();
        symlink("unrelated", dir.join("42.2.d.novpn-42.scope")).unwrap();
        let items = records(&dir, &proc, user).unwrap();
        assert_eq!(items.len(), 1);
        let row = &items[0];
        let report = || inspect(row, user, &proc, &mut Cache::default());
        assert!(report().unwrap().contains("\"escaped\":0"));
        let root = proc.join("42");
        fs::write(root.join("task/42/children"), "43 44 45").unwrap();
        set(43, 42, 110, "app.slice/app-foo-43.scope");
        set(44, 42, 110, "app.slice/viavpn-44.scope");
        set(45, 99, 110, "app.slice/app-foo-45.scope");
        fs::write(proc.join("43/cmdline"), b"x\0--type=renderer\0").unwrap();
        for pid in [44, 45] {
            fs::write(
                proc.join(format!("{pid}/cmdline")),
                b"x\0--type=network-service\0",
            )
            .unwrap();
        }
        assert_eq!(escaped_child(row, user, &proc), None);
        fs::write(
            proc.join("43/cmdline"),
            b"x\0--type=utility\0--utility-sub-type=network.mojom.NetworkService\0",
        )
        .unwrap();
        assert_eq!(escaped_child(row, user, &proc), Some(43));
        set(42, 1, 100, "app.slice/app-foo-42.scope");
        assert!(report().unwrap().contains("\"escaped\":42"));
        set(42, 1, 100, "app.slice/viavpn-42.scope");
        assert!(report().is_none());
        set(42, 1, 120, "app.slice/app-foo-42.scope");
        assert!(report().is_none());
        assert!(records(&dir, &proc, user).unwrap().is_empty());
        assert!(!dir.join(rec).exists());
        assert!(dir.join("unrelated").exists() && dir.join("42.2.d.novpn-42.scope").is_symlink());
        fs::remove_dir_all(&base).unwrap();
    }
}
