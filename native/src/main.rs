//! Event-driven NoVPN Steam observer. No network connections, package
//! downloads or privilege escalation. Linux only, no external crates.
mod events;
mod firewall;
mod mark_service;
mod model;
mod nft;
mod nft_generation;
mod open_flags;
mod scan;
mod settings;
mod socket_mark;
mod state;
mod steam_log;
use model::{number, Decision, Policy};
use scan::{Inventory, Roots, Scanner};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const USAGE:&str="novpn-steam-rs --version | --inspect | --observe SECONDS | --simulate FIXTURE UID [--poll] | --service UID MARK BPF VIA_VPN";

struct Options {
    roots: Roots,
    mark: u32,
    bpf: bool,
    policy: Policy,
    polling: bool,
    observe: Option<Duration>,
}

fn options(args: &[String]) -> io::Result<Options> {
    let fail = || io::Error::other(USAGE);
    let mut policy = Policy::default();
    let (roots, mark, bpf, polling) = match args {
        [cmd, raw] if cmd == "--observe" && events::user() != 0 => {
            let seconds = number(raw).filter(|s| *s <= 86400).ok_or_else(fail)?;
            return Ok(Options {
                roots: Roots::new(events::user(), None),
                mark: 0,
                bpf: false,
                policy,
                polling: false,
                observe: Some(Duration::from_secs(seconds.into())),
            });
        }
        [cmd, raw, mark, bpf, via] if cmd == "--service" && events::user() == 0 => {
            let uid = number(raw).ok_or_else(fail)?;
            let mark = mark_service::value(mark).ok_or_else(fail)?;
            if bpf != "0" && bpf != "1" {
                return Err(fail());
            }
            for id in via.split_ascii_whitespace() {
                policy.via_system.insert(number(id).ok_or_else(fail)?);
            }
            (Roots::new(uid, None), mark, bpf == "1", false)
        }
        [cmd, dir, raw, flags @ ..] if cmd == "--simulate" && events::user() != 0 => {
            if !(flags.is_empty() || (flags.len() == 1 && flags[0] == "--poll")) {
                return Err(fail());
            }
            let uid = number(raw).ok_or_else(fail)?;
            let path = fs::canonicalize(dir)?;
            if !path.join(".novpn-test").is_file() || path.metadata()?.uid() != events::user() {
                return Err(io::Error::other("expected a disposable test fixture"));
            }
            let roots = Roots::new(uid, Some(&path));
            for id in fs::read_to_string(path.join("via"))
                .unwrap_or_default()
                .split_ascii_whitespace()
            {
                policy.via_system.insert(number(id).ok_or_else(fail)?);
            }
            (roots, 0x2024, true, !flags.is_empty())
        }
        _ => return Err(fail()),
    };
    fs::create_dir_all(&roots.run)?;
    let dir = fs::symlink_metadata(&roots.run)?;
    if !dir.is_dir() || dir.uid() != events::user() || dir.mode() & 0o022 != 0 {
        return Err(io::Error::other("unsafe runtime folder"));
    }
    Ok(Options {
        roots,
        mark,
        bpf,
        policy,
        polling,
        observe: None,
    })
}

fn decide(
    snapshot: &model::Snapshot,
    roots: &Roots,
    policy: &mut Policy,
    known: &mut BTreeSet<u32>,
) -> Vec<Decision> {
    // The Steam hook already made an explicit decision. Only spawn the
    // unprivileged preferences reader when a process actually needs a rule.
    // A later untagged process with the same AppID must still trigger a read.
    let mut ids = BTreeSet::new();
    let mut rows = model::classify_with_rules(snapshot, policy, &mut ids);
    if !ids.is_subset(known) {
        let preferences = settings::preferences(roots).unwrap_or_else(|_| {
            eprintln!("Не удалось прочитать правила пользователя Steam");
            BTreeMap::new()
        });
        // Rewalking every ancestor only matters when those rules changed.
        if preferences != policy.preferences {
            policy.preferences = preferences;
            rows = model::classify(snapshot, policy);
        }
    }
    *known = ids;
    rows
}

/// Sweep membership on a bounded timer as well as listening for directory
/// events. A launcher may exec in place without creating another cgroup.
fn run(mut opts: Options) -> io::Result<()> {
    events::setup();
    let roots = opts.roots;
    let mut watcher = events::Watcher::new(opts.polling);
    let mut feed = steam_log::Feed::new();
    let mut inventory = Inventory::collect(&roots.session);
    watcher.reconcile(&roots.session, &inventory);
    let mut scanner = Scanner::new(roots.clone());
    let until = opts.observe.map(|d| Instant::now() + d);
    let mut last_preview = String::new();
    let mut sweeps = 0u64;
    let mut peak_games = 0;
    let mut firewall = until
        .is_none()
        .then(|| firewall::Firewall::new(roots.clone(), opts.mark, opts.bpf));
    if let Some(manager) = &mut firewall {
        manager.reclaim(&inventory);
    } else {
        eprintln!("Режим наблюдения. Правила и файлы системы не изменяются.");
    }
    let mut known = BTreeSet::new();
    let mut writer = state::Writer::default();
    let mut notices = BTreeMap::new();
    let mut next_walk = Instant::now() + Duration::from_secs(10);
    let mut burst = 0;
    let mut retries = 4;
    let mut changed_attempts = 0usize;
    let mut exec_attempts = 0usize;
    let mut warm = Instant::now();
    let mut window = Instant::now();
    let mut force = false;
    eprintln!(
        "NoVPN Steam {VERSION} · Rust · {}",
        if watcher.degraded {
            "таймер"
        } else {
            "inotify"
        }
    );
    let mut result = Ok(());
    while !events::stopping() {
        let start = Instant::now();
        feed.drain(&mut scanner);
        let data = scanner.sample(&inventory);
        feed.follow(&roots, data.steam_active);
        if force {
            known.clear()
        }
        let mut rows = decide(&data, &roots, &mut opts.policy, &mut known);
        sweeps += 1;
        let launch_changed = if let Some(manager) = &mut firewall {
            manager.sync(&mut rows, &data, force)
        } else {
            let active_ids: BTreeSet<_> = rows
                .iter()
                .filter(|r| r.id > 0 && matches!(r.status, "pending" | "inherited" | "system"))
                .map(|r| r.id)
                .collect();
            peak_games = peak_games.max(active_ids.len());
            let preview = state::render(&rows, watcher.degraded, data.limited).1;
            if preview != last_preview {
                print!("{preview}");
                last_preview = preview;
            }
            false
        };
        scanner.remember(&data, &rows);
        for row in &rows {
            let item = row.status;
            if notices.insert((row.ino, row.id), item) != Some(item) {
                warm = Instant::now() + Duration::from_secs(2);
                if firewall.is_some() {
                    eprintln!("Steam AppID {} · {} · {}", row.id, row.status, row.reason);
                }
            }
        }
        notices.retain(|key, _| rows.iter().any(|r| (r.ino, r.id) == *key));
        if firewall.is_some() {
            if let Err(e) = writer.save(&roots, &rows, watcher.degraded, data.limited) {
                result = Err(e);
                break;
            }
        }
        if events::stopping() {
            break;
        }
        let active = !rows.is_empty();
        // The launch changing during a commit is independent of the unit
        // starting empty. Do not spend one backoff budget on both events.
        let retrying_pending = retries > 0 && data.pending;
        if !launch_changed {
            changed_attempts = 0;
        }
        if !data.incomplete_launch {
            exec_attempts = 0;
        }
        let delay = if launch_changed && changed_attempts < 3 {
            changed_attempts += 1;
            [1, 5, 20][changed_attempts - 1]
        } else if data.incomplete_launch && exec_attempts < 3 {
            exec_attempts += 1;
            [1, 5, 20][exec_attempts - 1]
        } else if retrying_pending {
            retries -= 1;
            [1100, 390, 100, 25][retries]
        } else if watcher.degraded {
            if active || data.steam_active {
                500
            } else {
                1000
            }
        } else if active {
            if Instant::now() < warm {
                350
            } else {
                1100
            }
        } else if data.steam_active {
            2000
        } else {
            10000
        };
        let mut pause = Duration::from_millis(delay).saturating_sub(start.elapsed());
        if let Some(end) = until {
            if Instant::now() >= end {
                break;
            }
            pause = pause.min(end.saturating_duration_since(Instant::now()));
        }
        let awaiting = if retrying_pending {
            data.awaiting.as_slice()
        } else {
            &[]
        };
        let wake = watcher.wait(pause, feed.fd(), &roots.session, awaiting);
        let dirty = wake.dirty;
        if until.is_some_and(|end| Instant::now() >= end) {
            break;
        }
        if events::stopping() {
            break;
        }
        force = events::refresh();
        // Collapse concurrent creates/moves into one scan, cap work during bursts.
        if dirty {
            if window.elapsed() >= Duration::from_millis(250) {
                window = Instant::now();
                burst = 0;
            }
            burst = (burst + 1).min(12);
            std::thread::sleep(wake.batch_delay(burst, window.elapsed()));
            retries = 4;
        } else {
            burst = 0
        }
        if force {
            scanner.refresh();
        }
        if dirty || force || launch_changed || watcher.degraded || Instant::now() >= next_walk {
            let next = Inventory::collect(&roots.session);
            scanner.discovered(&inventory, &next);
            inventory = next;
            watcher.reconcile(&roots.session, &inventory);
            next_walk = Instant::now() + Duration::from_secs(10);
        }
    }
    if let Some(mut manager) = firewall {
        manager.shutdown();
        writer.remove(&roots);
    } else {
        eprintln!(
            "Проверок {sweeps} · групп {} · игр {peak_games}",
            inventory.groups.len()
        );
    }
    result
}

fn start() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["--version"] {
        println!("NoVPN Steam v{VERSION} (Rust · {})", env::consts::ARCH);
        return Ok(());
    }
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    if matches!(
        args.first().map(String::as_str),
        Some("--mark-slice" | "--mark-torrent")
    ) {
        return mark_service::run(&args);
    }
    if args == ["--steam-log"] && events::user() != 0 {
        return steam_log::reader();
    }
    if args == ["--read-prefs"] && events::user() != 0 {
        let home = env::var_os("HOME").ok_or_else(|| io::Error::other("missing HOME"))?;
        for (id, route) in settings::rules_at(&Path::new(&home).join(".local/share/novpn/steam")) {
            println!("{id} {}", route.label());
        }
        return Ok(());
    }
    if args == ["--inspect"] && events::user() != 0 {
        let roots = Roots::new(events::user(), None);
        let mut scanner = Scanner::new(roots.clone());
        let inventory = Inventory::collect(&roots.session);
        let data = scanner.sample(&inventory);
        let mut policy = Policy::default();
        let rows = decide(&data, &roots, &mut policy, &mut BTreeSet::new());
        print!("{}", state::render(&rows, false, data.limited).1);
        return Ok(());
    }
    run(options(&args)?)
}

fn main() {
    if let Err(err) = start() {
        eprintln!("NoVPN Steam: {err}");
        std::process::exit(1)
    }
}
