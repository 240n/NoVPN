//! Bound all reads and watch only the selected login session's cgroup tree.
use crate::model::{confirmed, App, Decision, Route};
use crate::model::{legacy_id, number, Group, Pid, Process, Snapshot, Tags};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_GROUPS: usize = 768;
const MAX_PIDS: usize = 4096;
const MAX_DEPTH: usize = 12;
const EXEC_GRACE: Duration = Duration::from_secs(2);
const MIGRATION_GRACE: Duration = Duration::from_secs(2);
const ENV_LIMIT: u64 = 128 * 1024;

fn read_into(path: &Path, limit: u64, result: &mut String) -> io::Result<()> {
    result.clear();
    File::open(path)?.take(limit + 1).read_to_string(result)?;
    if result.len() > limit as usize {
        return Err(io::Error::other("limit exceeded"));
    }
    Ok(())
}

pub fn read_small(path: &Path, limit: u64) -> io::Result<String> {
    // procfs reports zero-length files. Reserve space for the common case
    // instead of growing the buffer through several small read syscalls.
    let mut result = String::with_capacity(limit.min(2048) as usize);
    read_into(path, limit, &mut result)?;
    Ok(result)
}

pub fn session(uid: u32) -> String {
    format!("user.slice/user-{uid}.slice/user@{uid}.service")
}

#[derive(Clone)]
pub struct Roots {
    pub uid: u32,
    pub session: PathBuf,
    pub proc: PathBuf,
    pub run: PathBuf,
    pub simulation: bool,
}

impl Roots {
    pub fn new(uid: u32, fixture: Option<&Path>) -> Self {
        let dir = fixture.unwrap_or_else(|| Path::new("/"));
        Self {
            uid,
            session: dir.join("sys/fs/cgroup").join(session(uid)),
            proc: dir.join("proc"),
            run: dir.join("run/novpn"),
            simulation: fixture.is_some(),
        }
    }
    pub fn valid_group(&self, relative: &str, ino: u64) -> bool {
        if !crate::model::safe_path(relative) {
            return false;
        }
        let mut path = self.session.clone();
        for part in relative.split('/') {
            path.push(part);
            let Ok(info) = fs::symlink_metadata(&path) else {
                return false;
            };
            if !info.is_dir() {
                return false;
            }
        }
        fs::metadata(path).is_ok_and(|info| info.ino() == ino)
    }
    /// Confirm the exact task set just before changing marking rules. A
    /// launcher can move or exec while the user's preferences are being read.
    pub fn unchanged(&self, snapshot: &Snapshot, rel: &str, ino: u64) -> bool {
        if !self.valid_group(rel, ino) {
            return false;
        }
        let root = self.session.join(rel);
        let mut subtree = Inventory::collect(&root);
        if subtree.limited {
            return false;
        }
        subtree.groups.insert(String::new(), ino);
        for (suffix, current) in subtree.groups {
            let path = if suffix.is_empty() {
                rel.to_owned()
            } else {
                format!("{rel}/{suffix}")
            };
            let Some(group) = snapshot.groups.get(&path) else {
                return false;
            };
            if group.ino != current || group.incomplete {
                return false;
            }
            let Ok(raw) = read_small(&self.session.join(&path).join("cgroup.procs"), 65536) else {
                return false;
            };
            let Some(live) = raw
                .split_ascii_whitespace()
                .map(number)
                .collect::<Option<HashSet<_>>>()
            else {
                return false;
            };
            if live.len() != group.pids.len() {
                return false;
            }
            for pid in &group.pids {
                let Some(p) = snapshot.processes.get(pid) else {
                    return false;
                };
                if !live.contains(pid) || p.group != path {
                    return false;
                }
                let dir = self.proc.join(pid.to_string());
                if !self.simulation && !fs::metadata(&dir).is_ok_and(|m| m.uid() == self.uid) {
                    return false;
                }
                let Some((key, parent)) = read_small(&dir.join("stat"), 8192)
                    .ok()
                    .and_then(|line| stat(&line))
                else {
                    return false;
                };
                if key.start != p.start
                    || key.name != p.name
                    || key.env_id != p.env_id
                    || parent != p.parent
                {
                    return false;
                }
            }
        }
        true
    }
}

#[derive(Default)]
pub struct Inventory {
    pub groups: BTreeMap<String, u64>,
    pub limited: bool,
}

impl Inventory {
    pub fn collect(root: &Path) -> Self {
        let mut inventory = Inventory::default();
        inventory.descend(root, "", 0);
        inventory
    }

    fn descend(&mut self, root: &Path, relative: &str, depth: usize) {
        let list = match fs::read_dir(root) {
            Ok(list) => list,
            Err(e) => {
                if e.kind() != io::ErrorKind::NotFound {
                    self.limited = true
                }
                return;
            }
        };
        for file in list.flatten() {
            if !file.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            if depth >= MAX_DEPTH || self.groups.len() >= MAX_GROUPS {
                self.limited = true;
                return;
            }
            let Ok(name) = file.file_name().into_string() else {
                self.limited = true;
                continue;
            };
            let rel = if relative.is_empty() {
                name
            } else {
                format!("{relative}/{name}")
            };
            let Ok(info) = fs::symlink_metadata(file.path()) else {
                continue;
            };
            if !info.is_dir() {
                continue;
            }
            self.groups.insert(rel.clone(), info.ino());
            self.descend(&file.path(), &rel, depth + 1);
        }
    }
}

#[derive(PartialEq, Eq, Clone, Debug)]
struct Identity {
    start: u64,
    env_id: u64,
    name: String,
}

/// comm between parentheses can include spaces or trailing parentheses.
fn stat(line: &str) -> Option<(Identity, Pid)> {
    let (heading, tail) = line.rsplit_once(") ")?;
    let name = heading.split_once('(')?.1.to_owned();
    let mut fields = tail.split_ascii_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    let start = fields.nth(17)?.parse().ok()?; // field 22
    let env_id = fields
        .nth(27)
        .and_then(|v| v.parse().ok())
        .unwrap_or_default(); // field 50
    Some((
        Identity {
            start,
            name,
            env_id,
        },
        parent,
    ))
}

#[derive(Clone)]
struct Cached {
    key: Identity,
    group: String,
    tags: Option<Tags>,
}

pub struct Scanner {
    pub roots: Roots,
    cache: HashMap<Pid, Cached>,
    prefix: String,
    last_steam: bool,
    quiet: HashMap<String, (u64, Vec<Pid>)>,
    full_at: Instant,
    settling: HashMap<u64, Instant>,
    gaps: HashMap<Pid, Instant>,
    confirmed: HashMap<Pid, (u64, App, Route, bool)>,
    reported: HashMap<Pid, (u64, App, Instant)>,
}

impl Scanner {
    pub fn new(roots: Roots) -> Self {
        let prefix = format!("0::/{}/", session(roots.uid));
        Self {
            roots,
            cache: HashMap::new(),
            prefix,
            last_steam: false,
            quiet: HashMap::new(),
            full_at: Instant::now(),
            settling: HashMap::new(),
            gaps: HashMap::new(),
            confirmed: HashMap::new(),
            reported: HashMap::new(),
        }
    }

    /// A new transient unit may contain the systemd executor or a launcher
    /// before the game execs in place. Do not cache it as an unrelated unit
    /// on the very first event. Reuse the bounded startup retry budget.
    pub fn discovered(&mut self, old: &Inventory, new: &Inventory) {
        let now = Instant::now();
        self.settling.retain(|_, until| *until > now);
        for (rel, ino) in &new.groups {
            if self.settling.len() >= MAX_GROUPS {
                break;
            }
            if !rel.ends_with(".slice") && old.groups.get(rel) != Some(ino) {
                self.settling.insert(*ino, now + EXEC_GRACE);
            }
        }
    }

    fn owned(&self, dir: &Path, group: Option<&str>) -> bool {
        let Ok(raw) = read_small(&dir.join("status"), 32768) else {
            return false;
        };
        let Some(ids) = raw.lines().find_map(|s| s.strip_prefix("Uid:")) else {
            return false;
        };
        let mut fields = ids.split_ascii_whitespace();
        if !(0..4).all(|_| fields.next().and_then(number) == Some(self.roots.uid)) {
            return false;
        }
        let Ok(path) = read_small(&dir.join("cgroup"), 8192) else {
            return false;
        };
        path.lines().any(|line| {
            line.strip_prefix(&self.prefix)
                .is_some_and(|path| group.is_none_or(|name| path == name))
        })
    }

    fn metadata(&mut self, group: &str, pid: Pid) -> Option<Process> {
        let dir = self.roots.proc.join(pid.to_string());
        let meta = fs::symlink_metadata(&dir).ok()?;
        if !meta.is_dir() || (!self.roots.simulation && meta.uid() != self.roots.uid) {
            return None;
        }
        let line = read_small(&dir.join("stat"), 8192).ok()?;
        let (key, parent) = stat(&line)?;
        let same = self
            .cache
            .get(&pid)
            .is_some_and(|c| c.key == key && c.group == group);
        if !same {
            if !self.owned(&dir, Some(group)) {
                return None;
            }
            self.cache.insert(
                pid,
                Cached {
                    key: key.clone(),
                    group: group.to_owned(),
                    tags: None,
                },
            );
        }
        Some(Process {
            pid,
            parent,
            start: key.start,
            env_id: key.env_id,
            name: key.name,
            group: group.to_owned(),
            tags: Tags::default(),
            reported: self
                .reported
                .get(&pid)
                .filter(|(start, _, _)| *start == key.start)
                .map(|(_, app, _)| *app),
            previous: self
                .confirmed
                .get(&pid)
                .filter(|(start, _, _, _)| {
                    *start == key.start
                        && self
                            .gaps
                            .get(&pid)
                            .is_none_or(|t| t.elapsed() < MIGRATION_GRACE)
                })
                .map(|(_, app, route, dns)| (*app, *route, *dns)),
        })
    }

    fn tags(&mut self, proc: &Process) -> Option<Tags> {
        let cached = self.cache.get(&proc.pid)?;
        if let Some(tags) = &cached.tags {
            return Some(tags.clone());
        }
        let dir = self.roots.proc.join(proc.pid.to_string());
        if !self.owned(&dir, Some(&proc.group)) {
            return None;
        }
        let mut bytes = Vec::new();
        File::open(dir.join("environ"))
            .ok()?
            .take(ENV_LIMIT)
            .read_to_end(&mut bytes)
            .ok()?;
        let tags = Tags::read(&bytes);
        drop(bytes);
        let (after, _) = stat(&read_small(&dir.join("stat"), 8192).ok()?)?;
        if after != cached.key {
            return None;
        }
        self.cache.get_mut(&proc.pid)?.tags = Some(tags.clone());
        Some(tags)
    }

    pub fn report(&mut self, pid: Pid, app: App, start: u64, add: bool) {
        if add {
            if self.reported.len() >= MAX_PIDS && !self.reported.contains_key(&pid) {
                return;
            }
            self.reported.insert(pid, (start, app, Instant::now()));
            self.quiet.retain(|_, (_, pids)| !pids.contains(&pid));
        } else if self.reported.get(&pid).is_some_and(|(_, id, _)| *id == app) {
            self.reported.remove(&pid);
            self.confirmed.remove(&pid);
            self.gaps.remove(&pid);
        }
    }

    pub fn refresh(&mut self) {
        self.quiet.clear();
        self.cache.clear();
    }

    pub fn remember(&mut self, s: &Snapshot, rows: &[Decision]) {
        let mut live = confirmed(s, rows);
        // A scope move can briefly leave a running task out of both
        // membership lists. Keep only its identity, never the missing rule.
        // A visible conflict, a different UID or PID reuse cancels the grace.
        let mut gaps = HashMap::new();
        for (&pid, &info) in &self.confirmed {
            if live.len() >= MAX_PIDS || self.cache.contains_key(&pid) || live.contains_key(&pid) {
                continue;
            }
            let since = self.gaps.get(&pid).copied().unwrap_or_else(Instant::now);
            if since.elapsed() < MIGRATION_GRACE
                && process_start(&self.roots.proc, pid) == Some(info.0)
                && self.owned(&self.roots.proc.join(pid.to_string()), None)
            {
                gaps.insert(pid, since);
                live.insert(pid, info);
            }
        }
        self.gaps = gaps;
        self.confirmed = live;
    }

    /// Cache the exact member lists of unrelated desktop groups. Check their
    /// PIDs again when membership changes, when needed as a parent or on the
    /// slower sweep. Never reuse this shortcut for candidates or active games.
    pub fn sample(&mut self, inventory: &Inventory) -> Snapshot {
        let mut s = Snapshot {
            limited: inventory.limited,
            ..Default::default()
        };
        let now = Instant::now();
        if now >= self.full_at {
            self.quiet.clear();
            self.full_at = now + Duration::from_secs(12);
        }
        let mut deferred = HashMap::new();
        let mut seen = HashSet::new();
        let mut changed = Vec::new();
        // One scratch buffer for the entire sweep. Even a failed, partial
        // read must never become another group's membership list.
        let mut members = String::with_capacity(256);
        for (rel, ino) in &inventory.groups {
            let folder = self.roots.session.join(rel);
            let mut group = Group {
                ino: *ino,
                ..Default::default()
            };
            if read_into(&folder.join("cgroup.procs"), 65536, &mut members).is_err() {
                group.incomplete = true;
                members.clear();
            }
            for raw in members.split_ascii_whitespace() {
                let Some(pid) = number(raw) else {
                    group.incomplete = true;
                    continue;
                };
                if group.pids.len() >= 1024 || seen.len() >= MAX_PIDS {
                    s.limited = true;
                    group.incomplete = true;
                    break;
                }
                if !seen.insert(pid) {
                    group.incomplete = true;
                    continue;
                }
                group.pids.push(pid);
            }
            if group.pids.is_empty() && (rel.ends_with(".scope") || rel.ends_with(".service")) {
                s.pending = true;
                if !self.roots.simulation
                    && !group.incomplete
                    && s.awaiting.len() < crate::events::MAX_ARRIVALS
                    && self.settling.get(ino).is_some_and(|until| now < *until)
                {
                    s.awaiting.push(rel.clone());
                }
            }
            let quiet = !group.incomplete
                && self
                    .quiet
                    .get(rel)
                    .is_some_and(|(key, pids)| key == ino && *pids == group.pids);
            if quiet {
                for &pid in &group.pids {
                    deferred.insert(pid, rel);
                }
            } else {
                self.quiet.remove(rel);
                let Ok(info) = fs::symlink_metadata(&folder) else {
                    s.pending = true;
                    continue;
                };
                if !info.is_dir() || info.ino() != *ino {
                    s.pending = true;
                    continue;
                }
                for &pid in &group.pids {
                    if let Some(p) = self.metadata(rel, pid) {
                        s.steam_active |= p.client();
                        s.processes.insert(pid, p);
                    } else {
                        group.incomplete = true;
                    }
                }
                changed.push(rel);
            }
            s.groups.insert(rel.clone(), group);
        }
        // A newly created game may have an intermediate launcher in an older
        // group. Look up only the necessary ancestors, validating each one.
        let mut parents: Vec<_> = s.processes.values().map(|p| p.parent).collect();
        while let Some(pid) = parents.pop() {
            if let Some(rel) = deferred.remove(&pid) {
                if let Some(p) = self.metadata(rel, pid) {
                    s.steam_active |= p.client();
                    parents.push(p.parent);
                    s.processes.insert(pid, p);
                }
            }
        }
        self.cache.retain(|pid, _| seen.contains(pid));
        self.reported.retain(|pid, (start, _, when)| {
            self.cache.get(pid).map_or_else(
                || when.elapsed() < Duration::from_secs(2),
                |cached| cached.key.start == *start,
            )
        });
        self.quiet.retain(|rel, _| s.groups.contains_key(rel));
        let mut interested = HashSet::new();
        for p in s.processes.values_mut() {
            let candidate = p.client()
                || legacy_id(&p.group).is_some()
                || p.group.starts_with("novpn.slice/")
                || p.group.contains("steam")
                || p.name.contains("proton")
                || p.previous.is_some()
                || p.reported.is_some();
            if candidate {
                interested.insert(p.pid);
            }
            if p.client() {
                continue;
            }
            // Steam may have exited already. Read launch tags for isolated
            // units even without a live client or a conventional unit name.
            if !candidate
                && !s.steam_active
                && !self.last_steam
                && !p
                    .group
                    .split('/')
                    .any(|unit| unit.ends_with(".scope") || unit.ends_with(".service"))
            {
                continue;
            }
            if let Some(tags) = self.tags(p) {
                if tags.steam_client
                    || tags.app.is_some()
                    || tags.launch_hint
                    || tags.route.is_some()
                {
                    interested.insert(p.pid);
                }
                s.steam_active |= tags.steam_client;
                p.tags = tags;
            } else if let Some(g) = s.groups.get_mut(&p.group) {
                g.incomplete = true;
            }
        }
        // Keep descendants visible even after an intermediate launcher execs.
        for p in s.processes.values() {
            let mut parent = p.parent;
            for _ in 0..24 {
                if interested.contains(&parent) {
                    interested.insert(p.pid);
                    break;
                }
                let Some(next) = s.processes.get(&parent) else {
                    break;
                };
                parent = next.parent;
            }
        }
        if self.last_steam != s.steam_active {
            self.quiet.clear();
        } else {
            for rel in changed {
                let g = &s.groups[rel];
                let fresh = self.settling.get(&g.ino).is_some_and(|until| *until > now);
                // Membership alone is not a coherent snapshot. A launcher
                // can exec while reading /proc/*/environ. In that case even
                // a known AppID must not retire the short startup retries.
                if fresh && g.incomplete && !g.pids.is_empty() {
                    s.incomplete_launch = true;
                    s.pending = true;
                } else if g.pids.iter().any(|pid| interested.contains(pid)) {
                    self.settling.remove(&g.ino);
                } else if fresh {
                    s.pending = true;
                } else if !g.incomplete {
                    self.quiet.insert(rel.clone(), (g.ino, g.pids.clone()));
                }
            }
        }
        self.last_steam = s.steam_active;
        s
    }
}

pub fn process_start(root: &Path, pid: Pid) -> Option<u64> {
    let line = read_small(&root.join(pid.to_string()).join("stat"), 8192).ok()?;
    stat(&line).map(|(key, _)| key.start)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scratch_reads_are_bounded_and_do_not_mix_members() {
        let path = Path::new("/proc/self/stat");
        let mut data = "stale".to_owned();
        assert!(read_into(path, 8, &mut data).is_err());
        assert_eq!(data.len(), 9);
        read_into(path, 8192, &mut data).unwrap();
        assert_eq!(
            data.split_once(' ').unwrap().0,
            std::process::id().to_string()
        );
        assert!(read_into(Path::new("/proc/self/nonexistent-novpn"), 8, &mut data).is_err());
        assert!(data.is_empty());
    }
    #[test]
    fn stat_fields() {
        let input = format!(
            "123 (name) (with)) S {}",
            (4..=52)
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        );
        let (tag, parent) = stat(&input).unwrap();
        assert_eq!((tag.start, tag.env_id, parent), (22, 50, 4));
        assert_eq!(tag.name, "name) (with)");
    }
}
