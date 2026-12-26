//! Classify evidence separately from applying policy. No privileged operations here.
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub type Pid = u32;
pub type App = u32;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Ord, PartialOrd)]
pub enum Route {
    Direct,
    System,
}

impl Route {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "direct" => Some(Self::Direct),
            "vpn" => Some(Self::System),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::System => "vpn",
        }
    }
}

#[path = "groups.rs"]
mod groups;
pub use groups::{legacy_id, number, safe_path};

#[derive(Default, Clone, Debug)]
pub struct Tags {
    pub app: Option<App>,
    pub multiple: bool,
    pub conflict: bool,
    pub route: Option<Route>,
    pub hook: Option<Route>,
    pub source: &'static str,
    pub steam_client: bool,
    pub system_dns: bool,
    pub launch_hint: bool,
}

impl Tags {
    /// Retain only the fields needed to identify the launch. Never retain argv,
    /// the environment block or any account information.
    pub fn read(data: &[u8]) -> Self {
        let mut result = Self::default();
        let mut ids = [None; 3];
        let mut hook_id = None;
        let mut hook_mode = None;
        for pair in data.split_inclusive(|c| *c == 0) {
            let Some(entry) = pair.strip_suffix(&[0]) else {
                continue;
            };
            let Some(index) = entry.iter().position(|v| *v == b'=') else {
                continue;
            };
            if matches!(
                &entry[..index],
                b"SteamAppId" | b"SteamGameId" | b"STEAM_COMPAT_APP_ID" | b"STEAM_COMPAT_DATA_PATH"
            ) && !matches!(&entry[index + 1..], b"0" | b"")
            {
                result.launch_hint = true;
            }
            if index > 32 || entry.len() - index > 32 {
                continue;
            }
            let Ok(value) = std::str::from_utf8(&entry[index + 1..]) else {
                continue;
            };
            match &entry[..index] {
                b"SteamAppId" => ids[0] = number(value),
                b"SteamGameId" => ids[1] = number(value),
                b"STEAM_COMPAT_APP_ID" => ids[2] = number(value),
                b"NOVPN_DNS" => result.system_dns = value == "system",
                b"NOVPN_ROUTE" => result.route = Route::parse(value),
                b"NOVPN_GAME_ID" => hook_id = number(value),
                b"NOVPN_GAME_MODE" => hook_mode = Route::parse(value),
                b"NOVPN_GAME_SOURCE" => {
                    result.source = match value {
                        "explicit" => "explicit",
                        "rule" => "rule",
                        "global" => "global",
                        "client" => "client",
                        _ => "hook",
                    }
                }
                b"NOVPN_STEAM_CLIENT" => result.steam_client = value == "1",
                _ => {}
            }
        }
        let mut app_ids = ids.into_iter().flatten();
        result.app = app_ids.next();
        for other in app_ids {
            result.multiple = true;
            result.conflict |= Some(other) != result.app;
        }
        result.launch_hint |= hook_mode.is_some();
        if hook_id.is_some() && result.app.is_some() && hook_id != result.app {
            result.conflict = true;
        }
        if hook_id.is_some() && (hook_id == result.app || result.app.is_none()) {
            result.hook = hook_mode;
            result.app = hook_id;
            if result.source.is_empty() {
                result.source = "hook";
            }
        }
        result
    }
}

#[derive(Clone, Debug)]
pub struct Process {
    pub pid: Pid,
    pub parent: Pid,
    pub start: u64,
    pub env_id: u64,
    pub name: String,
    pub group: String,
    pub tags: Tags,
    pub previous: Option<(App, Route, bool)>,
    pub reported: Option<App>,
}

impl Process {
    pub fn client(&self) -> bool {
        matches!(
            self.name.as_str(),
            "steam" | "steam.sh" | "steam-runtime" | "steam-native"
        )
    }
    pub fn role(&self) -> &'static str {
        if self.client() {
            return "steam";
        }
        let name = self.name.to_ascii_lowercase();
        if name.contains("proton") {
            "proton"
        } else if name.starts_with("wine") || name.ends_with(".exe") {
            "wine"
        } else if name.starts_with("pressure-vessel") || name == "bwrap" || name.starts_with("pv-")
        {
            "runtime"
        } else if name.contains("launch") || name.starts_with("steam-") {
            "launcher"
        } else {
            "process"
        }
    }
}

#[derive(Default, Clone, Debug)]
pub struct Group {
    pub ino: u64,
    pub pids: Vec<Pid>,
    pub incomplete: bool,
}

#[derive(Default, Debug)]
pub struct Snapshot {
    pub groups: BTreeMap<String, Group>,
    pub processes: HashMap<Pid, Process>,
    pub limited: bool,
    pub steam_active: bool,
    pub pending: bool,
    /// Reading /proc raced exec or a move in a newly discovered unit.
    pub incomplete_launch: bool,
    /// Just-created empty units, eligible for a one-shot population wakeup.
    pub awaiting: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Policy {
    pub via_system: BTreeSet<App>,
    pub preferences: BTreeMap<App, Route>,
}

pub type Step = (Pid, u64, &'static str);

#[derive(Debug, Clone)]
pub struct Decision {
    pub path: String,
    pub ino: u64,
    pub id: App,
    pub wanted: Option<Route>,
    pub effective: Option<Route>,
    pub reason: &'static str,
    pub evidence: &'static str,
    pub status: &'static str,
    pub chain: Vec<Step>,
    pub count: usize,
    pub system_dns: bool,
}

impl Decision {
    pub fn needs_mark(&self) -> bool {
        self.status == "pending" && self.wanted == Some(Route::Direct)
    }
    pub fn block(&mut self, status: &'static str) {
        self.status = status;
        self.effective = None;
    }
}

#[derive(Default, Clone)]
struct Trace {
    id: Option<App>,
    strong: bool,
    conflict: bool,
    launcher: bool,
    system_dns: bool,
    client: Option<Route>,
    signal: Option<Route>,
    explicit: Option<Route>,
    via: &'static str,
    evidence: &'static str,
    chain: Vec<Step>,
}

fn in_direct(path: &str) -> bool {
    path == "novpn.slice" || path.starts_with("novpn.slice/")
}

fn via_scope(path: &str) -> bool {
    path.strip_prefix("app.slice/viavpn-")
        .and_then(|part| part.split('/').next())
        .and_then(|unit| unit.strip_suffix(".scope"))
        .and_then(number)
        .is_some()
}

fn trace(s: &Snapshot, p: &Process) -> Trace {
    let mut t = Trace::default();
    let mut current = p;
    let mut own_group = true;
    let mut previous = None;
    let mut visible = 1;
    for depth in 0..24 {
        if t.chain.iter().any(|(id, _, _)| *id == current.pid) {
            break;
        }
        t.chain.push((current.pid, current.start, current.role()));
        let tags = &current.tags;
        // A fresh viavpn scope is an explicit opt-out. An older direct
        // parent (or stale inherited hook) cannot turn marking back on.
        if t.explicit.is_none() && via_scope(&current.group) {
            t.explicit = Some(Route::System);
            t.via = "explicit";
        }
        let old_id = legacy_id(&current.group);
        if current.client()
            || tags.app.is_some()
            || old_id.is_some()
            || tags.steam_client
            || current.reported.is_some()
            || current.previous.is_some()
            || tags.launch_hint
        {
            visible = t.chain.len();
        }
        if depth > 0 && current.group != p.group {
            own_group = false
        }
        t.system_dns |= tags.system_dns
            || current
                .group
                .starts_with("novpn.slice/novpn-systemdns.slice/");
        previous = previous.or(current.previous);
        if current.client() {
            if !own_group
                && depth > 0
                && !in_direct(&p.group)
                && p.group.ends_with(".scope")
                && !matches!(
                    p.name.as_str(),
                    "steamwebhelper" | "steamerrorrepor" | "steamservice"
                )
            {
                t.launcher = true;
            }
            t.client = Some(if in_direct(&current.group) {
                Route::Direct
            } else {
                Route::System
            });
            break;
        }
        if depth == 0 {
            t.launcher = tags.launch_hint || current.group.contains("app-steam-app");
        }
        if tags.steam_client && in_direct(&current.group) {
            t.client.get_or_insert(Route::Direct);
        }
        if let Some(id) = tags.app.or(old_id).or(current.reported) {
            if let Some(prev) = t.id {
                if prev != id {
                    if own_group {
                        t.conflict = true;
                    }
                    break;
                }
            } else {
                t.id = Some(id);
                t.evidence = if depth > 0 {
                    "parent"
                } else if tags.hook.is_some() {
                    "hook"
                } else if old_id.is_some() {
                    "scope"
                } else if current.reported.is_some() {
                    "steam-log"
                } else {
                    "appid"
                };
            }
            t.conflict |=
                tags.conflict || (old_id.is_some() && tags.app.is_some() && old_id != tags.app);
            t.conflict |= current.reported.is_some_and(|app| app != id);
            t.strong |= current.reported.is_some()
                || old_id.is_some()
                || tags.multiple
                || tags.hook.is_some()
                || tags.steam_client
                || tags.route.is_some();
            if t.explicit.is_none()
                && tags.hook.is_some()
                && !(tags.hook == Some(Route::Direct)
                    && (t.signal == Some(Route::System) || tags.route == Some(Route::System)))
            {
                t.explicit = tags.hook;
                t.via = tags.source;
            }
        }
        if t.signal.is_none() {
            t.signal = tags.route;
        }
        let Some(next) = s.processes.get(&current.parent) else {
            break;
        };
        // A recycled PID cannot be the original parent.
        if next.start > current.start {
            break;
        }
        current = next;
    }
    // A live Steam client plus an AppID in the ancestry is still current
    // evidence on a second pass. Do this before consulting cached identity.
    if t.client.is_some() && t.id.is_some() {
        t.strong = true;
    }
    // Keep an already confirmed process when its short-lived launcher exits.
    // A changed AppID, unlike a renamed executable, starts a new decision.
    if let Some((id, route, dns)) = previous {
        if t.id.is_none() || t.id == Some(id) {
            t.system_dns |= dns;
            if t.id.is_none() || !t.strong {
                t.evidence = "continuity";
            }
            t.id = Some(id);
            t.strong = true;
            if t.signal.is_none() && t.explicit.is_none() && t.client.is_none() {
                t.signal = Some(route);
            }
        }
    }
    t.chain.truncate(visible);
    t.chain.reverse();
    t
}

fn choose(
    t: &Trace,
    id: App,
    policy: &Policy,
    steam: Option<Route>,
    dependencies: &mut BTreeSet<App>,
) -> (Route, &'static str) {
    if let Some(route) = t.explicit {
        return (route, t.via);
    }
    if t.signal == Some(Route::System) {
        return (Route::System, "environment");
    }
    let client = t.client.or(steam);
    let opted_in = t.signal == Some(Route::Direct) || client == Some(Route::Direct);
    if opted_in {
        // Record every lookup, including misses, lesser-scoring processes and
        // descendants that may be merged into their parent after this pass.
        dependencies.insert(id);
        if let Some(&route) = policy.preferences.get(&id) {
            return (route, "rule");
        }
        if policy.via_system.contains(&id) {
            return (Route::System, "global");
        }
    }
    if let Some(route) = t.signal {
        return (route, "environment");
    }
    if let Some(route) = t.client {
        return (route, "parent");
    }
    if let Some(route) = steam {
        return (route, "client");
    }
    (Route::System, "default")
}

fn pick_group(
    s: &Snapshot,
    path: &str,
    g: &Group,
    policy: &Policy,
    steam: Option<Route>,
    dependencies: &mut BTreeSet<App>,
) -> Option<Decision> {
    let inherited = in_direct(path);
    let mut row = Decision {
        path: path.to_owned(),
        ino: g.ino,
        id: 0,
        wanted: None,
        effective: None,
        reason: "unknown",
        evidence: "unknown",
        status: "unknown",
        chain: Vec::new(),
        count: g.pids.len(),
        system_dns: false,
    };
    let mut unrelated = g.incomplete;
    let mut conflict = false;
    let mut weak = false;
    let mut hint = false;
    let mut best_score = 0usize;
    for pid in &g.pids {
        let Some(p) = s.processes.get(pid) else {
            unrelated = true;
            continue;
        };
        let t = trace(s, p);
        hint |= t.launcher;
        let Some(id) = t.id else {
            if t.launcher && row.id == 0 && row.chain.len() < t.chain.len() {
                row.chain = t.chain;
            }
            unrelated = true;
            continue;
        };
        if row.id != 0 && row.id != id {
            conflict = true;
        }
        if row.id == 0 {
            row.id = id;
        }
        weak |= !t.strong;
        conflict |= t.conflict;
        let (mode, reason) = choose(&t, id, policy, steam, dependencies);
        row.system_dns |= t.system_dns && mode == Route::Direct;
        if row.wanted.is_some() && row.wanted != Some(mode) {
            conflict = true;
        }
        let score = t.chain.len() + if t.explicit.is_some() { 32 } else { 0 };
        if score > best_score {
            best_score = score;
            row.wanted = Some(mode);
            row.reason = reason;
            row.evidence = t.evidence;
            row.chain = t.chain;
        }
    }
    if row.id == 0 && !hint {
        return None;
    }
    if !safe_path(path) {
        row.block("unsupported")
    } else if conflict {
        row.block("conflict")
    } else if row.id == 0 || weak {
        row.block("unconfirmed")
    } else if inherited {
        row.status = if row.wanted == Some(Route::System) {
            "shared"
        } else {
            "inherited"
        };
        row.effective = Some(Route::Direct);
    } else if unrelated
        || path.ends_with(".slice")
        || (!path.contains('/') && !path.ends_with(".scope") && !path.ends_with(".service"))
    {
        row.block("shared");
    } else if row.wanted == Some(Route::Direct) {
        row.status = "pending";
    } else {
        row.status = "system";
        row.effective = Some(Route::System);
    }
    Some(row)
}

/// No broad ancestor rule may also mark an unrelated descendant.
pub fn classify(s: &Snapshot, policy: &Policy) -> Vec<Decision> {
    classify_with_rules(s, policy, &mut BTreeSet::new())
}

pub fn classify_with_rules(
    s: &Snapshot,
    policy: &Policy,
    dependencies: &mut BTreeSet<App>,
) -> Vec<Decision> {
    let roots: BTreeSet<Route> = s
        .processes
        .values()
        .filter(|p| {
            p.client()
                || (p.tags.steam_client
                    && p.tags.app.is_none()
                    && !p.tags.launch_hint
                    && in_direct(&p.group))
        })
        .map(|p| {
            if in_direct(&p.group) {
                Route::Direct
            } else {
                Route::System
            }
        })
        .collect();
    let steam = if roots.len() == 1 {
        roots.iter().copied().next()
    } else {
        None
    };
    let mut rows = Vec::new();
    for (path, g) in &s.groups {
        if in_direct(path) {
            // The early shell may deliberately retain several games in
            // Steam's direct group. Report each game without marking the
            // shared Steam group or attributing its counters to one title.
            let mut games: BTreeMap<u32, Group> = BTreeMap::new();
            for pid in &g.pids {
                let Some(p) = s.processes.get(pid) else {
                    continue;
                };
                let result = trace(s, p);
                if result.id.is_none() && !result.launcher {
                    continue;
                }
                let sub = games
                    .entry(result.id.unwrap_or(0))
                    .or_insert_with(|| Group {
                        ino: g.ino,
                        ..Default::default()
                    });
                sub.pids.push(*pid);
            }
            for sub in games.values() {
                if let Some(row) = pick_group(s, path, sub, policy, steam, dependencies) {
                    rows.push(row);
                }
            }
        } else if let Some(row) = pick_group(s, path, g, policy, steam, dependencies) {
            rows.push(row);
        }
    }
    let mut suppressed = BTreeSet::new();
    for index in 0..rows.len() {
        let row = &rows[index];
        if !row.needs_mark() {
            continue;
        }
        let prefix = format!("{}/", row.path);
        let mut children = Vec::new();
        let mut shared = false;
        for (path, g) in s
            .groups
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
        {
            if g.pids.is_empty() && !g.incomplete {
                continue;
            }
            if let Some(child) = rows.iter().find(|r| {
                r.path == *path
                    && r.id == row.id
                    && r.system_dns == row.system_dns
                    && r.needs_mark()
            }) {
                children.push(child.path.clone());
            } else {
                shared = true;
                break;
            }
        }
        if shared || s.limited {
            rows[index].block(if shared { "shared" } else { "limited" })
        } else {
            suppressed.extend(children)
        }
    }
    rows.retain(|r| !suppressed.contains(&r.path));
    rows
}

/// A record is useful only while the same process, identified by both PID
/// and kernel start time, is still present in this login session.
pub fn confirmed(s: &Snapshot, rows: &[Decision]) -> HashMap<Pid, (u64, App, Route, bool)> {
    let mut result = HashMap::new();
    for row in rows {
        if !matches!(
            row.status,
            "marked" | "nft-only" | "inherited" | "system" | "pending"
        ) {
            continue;
        }
        let Some(route) = row.effective.or(row.wanted) else {
            continue;
        };
        // A single marked ancestor covers confirmed child groups too.
        // Record their identities so a game can outlive its launcher.
        let prefix = format!("{}/", row.path);
        let descendants = s
            .groups
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
            .map(|(_, group)| group)
            .filter(|_| matches!(row.status, "marked" | "nft-only" | "pending"));
        for group in s.groups.get(&row.path).into_iter().chain(descendants) {
            for id in &group.pids {
                let Some(p) = s.processes.get(id) else {
                    continue;
                };
                if trace(s, p).id == Some(row.id) {
                    result.insert(*id, (p.start, row.id, route, row.system_dns));
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_parent_is_not_relabelled_as_an_exited_launcher() {
        let mut s = Snapshot::default();
        for (pid, parent, name, group, app) in [
            (40, 1, "steam", "novpn.slice/novpn-40.scope", None),
            (51, 40, "new-launcher", "app.slice/new.service", Some(730)),
            (52, 51, "Proton-X", "app.slice/new.service", None),
            (53, 52, "other.exe", "games.slice/future.scope", None),
        ] {
            s.processes.insert(
                pid,
                Process {
                    pid,
                    parent,
                    start: pid.into(),
                    env_id: 0,
                    name: name.into(),
                    group: group.into(),
                    tags: Tags {
                        app,
                        ..Tags::default()
                    },
                    previous: None,
                    reported: None,
                },
            );
        }
        let first = trace(&s, &s.processes[&53]);
        assert!(first.strong);
        assert_eq!(first.evidence, "parent");
        s.processes.get_mut(&53).unwrap().previous = Some((730, Route::Direct, false));
        let next = trace(&s, &s.processes[&53]);
        assert_eq!(next.evidence, "parent");
        assert_eq!(next.chain, first.chain);
        s.processes.remove(&52);
        let orphan = trace(&s, &s.processes[&53]);
        assert_eq!(orphan.evidence, "continuity");
        assert_eq!(orphan.id, Some(730));
        assert_eq!(orphan.signal, Some(Route::Direct));
    }
    #[test]
    fn rejects_special_names_and_non_ids() {
        for value in ["", "0", "-1", "42x", "4294967296", "99\n", "９"] {
            assert_eq!(number(value), None);
        }
        for path in [
            "",
            "/tmp/file",
            "app.slice/./game.scope",
            "../game",
            "\";#",
            "a\\b",
            "a//b",
            "a\nb",
        ] {
            assert!(!safe_path(path));
        }
        assert!(safe_path("app.slice/app-Game42@vendor.scope"));
        assert_eq!(
            legacy_id("other.slice/app-steam-app123-999.scope"),
            Some(123)
        );
        assert_eq!(legacy_id("app-steam-app123-.scope"), None);
    }
    #[test]
    fn only_own_via_scopes_are_exempt() {
        assert!(via_scope("app.slice/viavpn-77.scope"));
        assert!(via_scope("app.slice/viavpn-123.scope/child"));
        for path in [
            "app.slice/viavpn-0.scope",
            "app.slice/viavpn-77.scope.old",
            "novpn.slice/viavpn-77.scope",
            "app.slice/viavpn-helper.scope",
        ] {
            assert!(!via_scope(path));
        }
    }
    #[test]
    fn fields_must_be_complete_and_agree() {
        let tags=Tags::read(b"SteamAppId=730\0SteamGameId=730\0NOVPN_ROUTE=vpn\0NOVPN_GAME_ID=730\0NOVPN_GAME_MODE=vpn\0NOVPN_GAME_SOURCE=explicit\0");
        assert_eq!(tags.app, Some(730));
        assert_eq!(tags.hook, Some(Route::System));
        assert_eq!(tags.source, "explicit");
        assert!(!tags.conflict && tags.multiple);
        assert!(Tags::read(b"SteamAppId=730\0SteamGameId=42\0").conflict);
        assert!(Tags::read(b"SteamAppId=730\0NOVPN_GAME_ID=123\0").conflict);
        assert_eq!(Tags::read(b"SteamAppId=730").app, None);
        assert_eq!(
            Tags::read(b"SteamAppId=0\0STEAM_COMPAT_APP_ID=42\0").app,
            Some(42)
        );
        assert!(Tags::read(b"STEAM_COMPAT_DATA_PATH=/test/path\0").launch_hint);
    }
    #[test]
    fn explicit_choices_then_user_rules_then_global_then_client() {
        let mut policy = Policy::default();
        policy.via_system.insert(42);
        let mut trace = Trace::default();
        let mut lookups = BTreeSet::new();
        assert_eq!(
            choose(&trace, 42, &policy, Some(Route::Direct), &mut lookups),
            (Route::System, "global")
        );
        assert_eq!(lookups, BTreeSet::from([42]));
        policy.preferences.insert(42, Route::Direct);
        assert_eq!(
            choose(&trace, 42, &policy, Some(Route::Direct), &mut lookups),
            (Route::Direct, "rule")
        );
        assert_eq!(
            choose(&trace, 42, &policy, Some(Route::System), &mut lookups),
            (Route::System, "client")
        );
        lookups.clear();
        trace.explicit = Some(Route::System);
        trace.via = "explicit";
        assert_eq!(
            choose(&trace, 42, &policy, Some(Route::Direct), &mut lookups),
            (Route::System, "explicit")
        );
        assert!(lookups.is_empty());
        trace.explicit = None;
        trace.signal = Some(Route::System);
        assert_eq!(
            choose(&trace, 42, &policy, Some(Route::Direct), &mut lookups),
            (Route::System, "environment")
        );
        assert!(lookups.is_empty());
    }
}
