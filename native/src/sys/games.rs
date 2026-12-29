//! Read the Steam observer's bounded v21 snapshot without trusting old PIDs or
//! reused cgroups. No command line or environment is exposed in the listing.
use crate::{
    assignments::id,
    config::{session, RUN},
    groups::{legacy_id, number, safe_path},
    invalid,
    support::ctl,
    torrent,
};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 2 * 1024 * 1024;
const FOLDERS: [&str; 4] = [
    "novpn.slice",
    "novpn.slice/novpn-systemdns.slice",
    torrent::BROWSER_SLICE,
    "app.slice",
];
const CGROUP: &str = "/sys/fs/cgroup";
pub type Scopes = BTreeMap<String, (String, u64)>;
struct Step {
    pid: u32,
    started: u64,
    fallback: &'static str,
}
struct Row {
    path: String,
    ino: u64,
    app: String,
    mode: String,
    reason: &'static str,
    evidence: &'static str,
    status: String,
    chain: Vec<Step>,
    system_dns: bool,
    managed: bool,
}
struct State {
    events: bool,
    limited: bool,
    rows: Vec<Row>,
}

fn live(base: &Path, rel: &str) -> Option<u64> {
    if !safe_path(rel) {
        return None;
    }
    let mut p = base.to_owned();
    let mut ino = None;
    for name in rel.split('/') {
        p.push(name);
        let st = p.symlink_metadata().ok()?;
        if !st.is_dir() {
            return None;
        }
        ino = Some(st.ino());
    }
    ino
}

fn raw_number(s: &str, limit: usize) -> io::Result<u64> {
    if s.len() > limit || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    s.parse().map_err(|_| invalid())
}
fn parse(input: &str, base: &Path) -> io::Result<State> {
    if input.len() > MAX_BYTES as usize || !input.is_ascii() {
        return Err(invalid());
    }
    let mut lines = input.lines();
    let header = lines
        .next()
        .ok_or_else(invalid)?
        .split('\t')
        .collect::<Vec<_>>();
    let ["v21", source @ ("events" | "poll"), health @ ("ok" | "limited")] = header.as_slice()
    else {
        return Err(invalid());
    };
    let mut data = State {
        events: *source == "events",
        limited: *health == "limited",
        rows: vec![],
    };
    for (i, line) in lines.enumerate() {
        if i >= 768 {
            data.limited = true;
            break;
        }
        let mut cols = line.splitn(12, '\t').collect::<Vec<_>>();
        let system_dns = cols.len() == 11 && cols.last() == Some(&"system-dns");
        if system_dns {
            cols.pop();
        }
        let &[path, inode, app, want, mode, reason, origin, state, count, steps] = cols.as_slice()
        else {
            return Err(invalid());
        };
        let ino = raw_number(inode, 20)?;
        let app = u32::try_from(raw_number(app, 10)?).map_err(|_| invalid())?;
        raw_number(count, 4)?;
        routes(want).ok_or_else(invalid)?;
        routes(mode).ok_or_else(invalid)?;
        status(state).ok_or_else(invalid)?;
        // The traffic meter also lists plain Steam launches. Those are not
        // consent to close a process during an update.
        let managed = match (state, mode) {
            ("marked" | "nft-only" | "inherited", "direct") => true,
            ("system", "vpn") => matches!(reason, "explicit" | "rule" | "global" | "hook"),
            _ => false,
        };
        let reason = reasons(reason).ok_or_else(invalid)?;
        let evidence = evidence(origin).ok_or_else(invalid)?;
        let mut chain = Vec::new();
        if !steps.is_empty() {
            for step in steps.split(',') {
                if chain.len() == 24 {
                    return Err(invalid());
                }
                let (pid, tail) = step.split_once(':').ok_or_else(invalid)?;
                let (start, role) = tail.split_once(':').ok_or_else(invalid)?;
                chain.push(Step {
                    pid: id(pid).ok_or_else(invalid)?,
                    started: raw_number(start, 20)?,
                    fallback: roles(role).ok_or_else(invalid)?,
                });
            }
        }
        let unsupported = state == "unsupported" && path == format!("unsupported-{inode}");
        if !unsupported && live(base, path) != Some(ino) {
            continue;
        }
        data.rows.push(Row {
            path: path.to_owned(),
            ino,
            app: if app == 0 {
                "?".into()
            } else {
                app.to_string()
            },
            mode: mode.into(),
            reason,
            evidence,
            status: state.into(),
            chain,
            system_dns,
            managed,
        });
    }
    Ok(data)
}
fn snapshot(user: u32, base: &Path) -> io::Result<Option<State>> {
    let file = match File::open(format!("{RUN}/steam-{user}.tsv")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let mut raw = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut raw)?;
    parse(&raw, base).map(Some)
}
fn canonical(folder: &str, name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".scope") else {
        return false;
    };
    let short = |prefix| stem.strip_prefix(prefix).and_then(number).is_some();
    match folder {
        torrent::BROWSER_SLICE => crate::chromium::unit_pid(name).is_some(),
        "app.slice" => short("viavpn-") || legacy_id(name).is_some(),
        "novpn.slice" | "novpn.slice/novpn-systemdns.slice" => {
            short("novpn-") || torrent::scope(name) || crate::chromium::unit_pid(name).is_some()
        }
        _ => false,
    }
}
fn key(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((f, n)) if canonical(f, n) => n.to_string(),
        _ => format!("steam/{path}"),
    }
}
fn entries(folder: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
}
fn named_scopes(user: u32, review: bool) -> Scopes {
    let prefix = session(user);
    let base = Path::new(CGROUP).join(&prefix);
    let mut paths = Scopes::new();
    for folder in FOLDERS {
        for path in entries(&base.join(folder)) {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !canonical(folder, name) || (review && legacy_id(name).is_some()) {
                continue;
            }
            let rel = format!("{folder}/{name}");
            let Some(ino) = live(&base, &rel) else {
                continue;
            };
            paths.insert(name.to_owned(), (format!("{prefix}/{rel}"), ino));
            if paths.len() >= 128 {
                return paths;
            }
        }
    }
    paths
}

fn with_observer(user: u32, mut paths: Scopes, state: Option<State>, review: bool) -> Scopes {
    let prefix = session(user);
    if let Some(state) = state {
        for row in state.rows {
            if paths.len() >= 128 {
                break;
            }
            if review && !row.managed {
                continue;
            }
            if matches!(
                row.status.as_str(),
                "system" | "nft-only" | "marked" | "inherited"
            ) && !row.path.ends_with(".slice")
            {
                paths
                    .entry(key(&row.path))
                    .or_insert_with(|| (format!("{prefix}/{}", row.path), row.ino));
            }
        }
    }
    paths
}

pub fn scopes(user: u32) -> Scopes {
    let base = Path::new(CGROUP).join(session(user));
    with_observer(
        user,
        named_scopes(user, false),
        snapshot(user, &base).ok().flatten(),
        false,
    )
}

pub fn update_scopes(user: u32) -> io::Result<Scopes> {
    let base = Path::new(CGROUP).join(session(user));
    let state = snapshot(user, &base)?;
    if state.as_ref().is_some_and(|s| s.limited) {
        return Err(io::Error::other("Неполный список процессов Steam."));
    }
    Ok(with_observer(user, named_scopes(user, true), state, true))
}

pub(super) fn clean(s: &str) -> Option<String> {
    let s = s
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        .take(60)
        .collect::<String>();
    (!s.is_empty()).then_some(s)
}
fn process_name(user: u32, step: &Step) -> Option<String> {
    let dir = Path::new("/proc").join(step.pid.to_string());
    if dir.metadata().ok()?.uid() != user {
        return None;
    }
    let text = fs::read_to_string(dir.join("stat")).ok()?;
    let (begin, tail) = text.rsplit_once(") ")?;
    if tail.split_whitespace().nth(19)?.parse::<u64>().ok()? != step.started {
        return None;
    }
    clean(begin.strip_prefix(&format!("{} (", step.pid))?)
}
fn name(user: u32, step: &Step) -> String {
    process_name(user, step).unwrap_or_else(|| step.fallback.to_owned())
}
pub fn detail(user: u32) -> io::Result<()> {
    let base = Path::new(CGROUP).join(session(user));
    let state = snapshot(user, &base)
        .map_err(|_| io::Error::other("Не удалось прочитать данные наблюдателя Steam."))?
        .ok_or_else(|| {
            io::Error::other("Нет данных наблюдателя Steam. Проверьте службу novpn-steam.")
        })?;
    println!(
        "Steam · Rust · {}",
        if state.events {
            "события"
        } else {
            "проверка по таймеру"
        }
    );
    if state.limited {
        println!("Часть процессов не проверена.")
    }
    if state.rows.is_empty() {
        println!("Нет обнаруженных игр.")
    }
    for row in state.rows {
        println!(
            "  AppID {}  ·  {}  ·  {}",
            row.app,
            routes(&row.mode).unwrap(),
            row.reason
        );
        println!("  {}  ·  {}", row.evidence, status(&row.status).unwrap());
        println!(
            "  {}{}",
            row.path,
            if row.system_dns {
                "  ·  DNS системы"
            } else {
                ""
            }
        );
        if !row.chain.is_empty() {
            let parts = row
                .chain
                .iter()
                .map(|s| format!("{} ({})", name(user, s), s.pid))
                .collect::<Vec<_>>();
            println!("  {}", parts.join(" → "));
        }
    }
    Ok(())
}
fn processes(dir: &Path) -> String {
    let mut folders = vec![dir.to_owned()];
    let mut counts = BTreeMap::new();
    for _ in 0..4096 {
        let Some(p) = folders.pop() else { break };
        folders.extend(entries(&p));
        let Ok(raw) = fs::read_to_string(p.join("cgroup.procs")) else {
            continue;
        };
        for pid in raw.lines().filter_map(id) {
            if let Some(n) = fs::read_to_string(format!("/proc/{pid}/comm"))
                .ok()
                .and_then(|s| clean(&s))
            {
                *counts.entry(n).or_insert(0_u32) += 1;
            }
        }
    }
    let mut ranked = counts.into_iter().collect::<Vec<_>>();
    ranked.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    ranked
        .into_iter()
        .map(|(s, n)| if n > 1 { format!("{s} x{n}") } else { s })
        .collect::<Vec<_>>()
        .join(", ")
}
fn label(route: &str) -> &'static str {
    match route {
        "direct" => "direct",
        "vpn" => "via VPN",
        _ => "?",
    }
}
pub fn list(user: u32) -> io::Result<()> {
    let unit = format!("novpn-mark@{user}.service");
    println!(
        "{unit}: {}",
        if crate::session::ready(user) {
            "active"
        } else {
            "NOT active, direct routing may be unavailable"
        }
    );
    let base = Path::new(CGROUP).join(session(user));
    let mut found = false;
    let state = snapshot(user, &base)?;
    let legacy = if state.is_none() {
        crate::read(format!("{RUN}/steam-{user}")).unwrap_or_default()
    } else {
        String::new()
    };
    let mut old_games = false;
    for folder in FOLDERS {
        let mut dirs = entries(&base.join(folder)).collect::<Vec<_>>();
        dirs.sort();
        for path in dirs {
            let Some(n) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !safe_path(n)
                || matches!(
                    n,
                    "novpn-anchor.service" | "novpn-systemdns.slice" | "novpn-torrent.slice"
                )
            {
                continue;
            }
            let mode = if folder != "app.slice" {
                if folder == torrent::BROWSER_SLICE || torrent::scope(n) {
                    "torrent"
                } else {
                    "direct"
                }
            } else if n.starts_with("viavpn-") && n.ends_with(".scope") {
                "via VPN"
            } else if state.is_none() && legacy_id(n).is_some() {
                old_games = true;
                label(
                    legacy
                        .lines()
                        .find_map(|s| {
                            let mut p = s.split_whitespace();
                            if p.next() == Some(n) {
                                p.next()
                            } else {
                                None
                            }
                        })
                        .unwrap_or("?"),
                )
            } else {
                continue;
            };
            let names = processes(&path);
            if !names.is_empty() {
                println!("{mode:<8} {n}: {names}");
                found = true;
            }
        }
    }
    if let Some(data) = state {
        for row in data.rows {
            if row.status == "inherited" {
                continue;
            }
            let path = row
                .path
                .strip_prefix("app.slice/")
                .filter(|p| !p.contains('/') && legacy_id(p).is_some())
                .unwrap_or(&row.path);
            let suffix = row
                .chain
                .last()
                .map(|s| format!(" · {}", name(user, s)))
                .unwrap_or_default();
            println!("{:<8} {path}: Steam {}{suffix}", label(&row.mode), row.app);
            found = true;
        }
    } else if old_games
        && !ctl(&[
            "is-active",
            "--quiet",
            &format!("novpn-steam@{user}.service"),
        ])?
    {
        println!(
            "novpn-steam@{user}.service: NOT active, Steam game routes are not being monitored"
        );
    }
    if !found {
        println!("(nothing started with novpn or viavpn is running)")
    }
    Ok(())
}
fn routes(s: &str) -> Option<&'static str> {
    match s {
        "direct" => Some("Напрямую"),
        "vpn" => Some("Как в системе"),
        "?" => Some("Не определён"),
        _ => None,
    }
}
fn reasons(s: &str) -> Option<&'static str> {
    match s {
        "explicit" => Some("Параметры запуска в Steam"),
        "rule" => Some("Правило для игры"),
        "global" => Some("Общее правило NoVPN"),
        "client" => Some("Режим клиента Steam"),
        "hook" => Some("Обработчик запуска NoVPN"),
        "parent" => Some("Режим родительского процесса"),
        "environment" => Some("Режим запуска NoVPN"),
        "default" => Some("Действуют настройки системы"),
        "unknown" => Some("Не удалось определить правило"),
        _ => None,
    }
}
fn evidence(s: &str) -> Option<&'static str> {
    match s {
        "scope" => Some("Стандартная группа Steam"),
        "appid" => Some("AppID в окружении игры"),
        "hook" => Some("Обработчик Steam"),
        "steam-log" => Some("Steam подтвердил AppID и PID в журнале запуска"),
        "parent" => Some("Цепочка родительских процессов"),
        "continuity" => Some("Тот же процесс после смены группы или закрытия лаунчера"),
        "unknown" => Some("Неизвестный формат запуска"),
        _ => None,
    }
}
fn status(s: &str) -> Option<&'static str> {
    match s {
        "marked" => Some("Правила для игры применены"),
        "nft-only" => Some("Работают правила nftables. Метка при создании сокета недоступна."),
        "system" => Some("Системный маршрут зависит от состояния VPN."),
        "inherited" => Some("Игра наследует прямой маршрут Steam."),
        "shared" => Some("У группы есть другие процессы. Отдельное правило не применено."),
        "conflict" => Some("Признаки запуска расходятся. NoVPN не менял маршрут группы."),
        "unconfirmed" => {
            Some("Данных о запуске пока недостаточно. Если игра уже открылась, проверьте её AppID.")
        }
        "unsupported" => Some("Формат имени группы не поддерживается. Маршрут не изменён."),
        "limited" => Some("Достигнут предел проверки процессов. Маршрут не подтверждён."),
        "changed" => Some("Группа меняется. NoVPN повторит проверку."),
        "error" => Some("Не удалось обновить правила. NoVPN повторит попытку."),
        _ => None,
    }
}
fn roles(s: &str) -> Option<&'static str> {
    match s {
        "steam" => Some("Steam"),
        "launcher" => Some("Лаунчер"),
        "runtime" => Some("Steam Runtime"),
        "proton" => Some("Proton"),
        "wine" => Some("Wine"),
        "process" => Some("Процесс"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_ignores_plain_steam_and_unconfirmed_routes() {
        let base = Path::new("/proc");
        let pid = std::process::id();
        let ino = base.join(pid.to_string()).metadata().unwrap().ino();
        for (mode, reason, status, managed) in [
            ("vpn", "default", "system", false),
            ("vpn", "client", "system", false),
            ("?", "unknown", "unconfirmed", false),
            ("direct", "rule", "shared", false),
            ("vpn", "rule", "system", true),
            ("direct", "client", "marked", true),
            ("direct", "client", "nft-only", true),
            ("direct", "client", "inherited", true),
        ] {
            let s=format!("v21\tevents\tok\n{pid}\t{ino}\t42\t{mode}\t{mode}\t{reason}\tscope\t{status}\t1\t42:77:proton\n");
            let state = parse(&s, base).unwrap();
            assert_eq!(state.rows[0].managed, managed);
            assert_eq!(
                !with_observer(1000, Scopes::new(), Some(state), true).is_empty(),
                managed
            );
            if status == "system" {
                assert_eq!(
                    with_observer(1000, Scopes::new(), Some(parse(&s, base).unwrap()), false).len(),
                    1
                );
            }
        }
    }
    #[test]
    fn browser_counters_are_scoped_to_our_slices() {
        let name = "app-org.chromium.Chromium-152.scope";
        assert!(!canonical("app.slice", name));
        assert!(!canonical(torrent::BROWSER_SLICE, "novpn-42.scope"));
        for folder in [
            "novpn.slice",
            "novpn.slice/novpn-systemdns.slice",
            torrent::BROWSER_SLICE,
        ] {
            assert_eq!(key(&format!("{folder}/{name}")), name);
        }
    }

    #[test]
    fn snapshot_validates_ancestry_and_inode() {
        let base = Path::new("/proc");
        let pid = std::process::id();
        let ino = base.join(pid.to_string()).metadata().unwrap().ino();
        let s=format!("v21\tevents\tok\n{pid}\t{ino}\t381210\tdirect\tdirect\tclient\tappid\tmarked\t1\t42:77:proton\tsystem-dns\n");
        let data = parse(&s, base).unwrap();
        assert_eq!(data.rows.len(), 1);
        assert!(data.rows[0].system_dns);
        assert_eq!(data.rows[0].app, "381210");
        assert!(parse(&s.replace(&format!("\t{ino}\t"), "\t0\t"), base)
            .unwrap()
            .rows
            .is_empty());
        assert!(parse(&s.replace("proton", "invalid"), base).is_err());
        assert!(parse(&s.replace("v21", "v20"), base).is_err());
        assert!(live(base, "self").is_none());
        assert!(live(base, "../etc").is_none());
        assert_eq!(
            key("app.slice/app-steam-app42-11.scope"),
            "app-steam-app42-11.scope"
        );
        assert_eq!(
            key("future.slice/app-steam-app42-11.scope"),
            "steam/future.slice/app-steam-app42-11.scope"
        );
    }
}
