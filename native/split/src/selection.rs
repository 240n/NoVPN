//! Game route selection happens once, before exec. The group is the lease:
//! cgroup.events stays populated even when a launcher exits before its children.
//! No polling thread or account, game packet or process inspection is required.
use crate::{
    Mode, check, group,
    probe::{self, Failure, Outcome},
};
use Mode::*;
use std::{
    fs,
    io::{self, Result},
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signal {
    Udp,
    Account(&'static str),
}
impl Signal {
    fn name(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Account(_) => "https",
        }
    }
    fn check(self, mode: Mode) -> Outcome<()> {
        match self {
            Self::Udp => probe::udp(
                probe::lookup("stun.cloudflare.com", false)?,
                Duration::from_millis(if mode == Vpn { 2300 } else { 850 }),
            ),
            Self::Account(name) => probe::head(
                name,
                probe::lookup(name, false)?,
                Duration::from_millis(if mode == Vpn { 5500 } else { 3800 }),
                true,
            )
            .map(|_| ()),
        }
    }
}
fn profile(why: &str) -> Vec<Signal> {
    let mut list = Vec::new();
    if let Some(host) = match why {
        "Blizzard/Overwatch" | "Battle.net" => Some("account.battle.net"),
        "Rockstar" => Some("socialclub.rockstargames.com"),
        _ => None,
    } {
        list.push(Signal::Account(host));
    }
    list.push(Signal::Udp);
    list
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Selection {
    mode: Mode,
    reason: &'static str,
}
/// A failure on one service is only a reason to compare paths, never to
/// change identities on a rejection, a DNS failure or a bad certificate.
fn select(
    initial: Mode,
    signals: &[Signal],
    mut test: impl FnMut(Mode, Signal) -> Result<Outcome<()>>,
) -> Result<Selection> {
    let keep = |reason| Selection {
        mode: initial,
        reason,
    };
    for &signal in signals {
        match test(initial, signal)? {
            Ok(()) => continue,
            Err(e) if !e.transient() => return Ok(keep("unconfirmed")),
            Err(_) => (),
        }
        match test(initial, signal)? {
            Ok(()) => continue,
            Err(e) if !e.transient() => return Ok(keep("unconfirmed")),
            Err(_) => (),
        }
        for &required in signals {
            let mut observed = test(Vpn, required)?;
            if observed == Err(Failure::Timeout) {
                observed = test(Vpn, required)?;
            }
            if observed.is_err() {
                return Ok(keep("unconfirmed"));
            }
        }
        return Ok(Selection {
            mode: Vpn,
            reason: "vpn-preflight",
        });
    }
    Ok(keep("verified"))
}
fn enter(relative: &str) -> Result<()> {
    fs::write(format!("/sys/fs/cgroup/{relative}/cgroup.procs"), "0")?;
    check(group()? == relative, "Игра вне выбранной группы")
}
fn location(base: &str, mode: Mode, id: u32) -> String {
    format!("{base}/{}/app-{id}", mode.name())
}
fn path(relative: &str) -> PathBuf {
    PathBuf::from("/sys/fs/cgroup").join(relative)
}
fn ensure(relative: &str) -> Result<()> {
    match fs::create_dir(path(relative)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => check(
            path(relative).symlink_metadata()?.is_dir(),
            "Группа недоступна",
        ),
        Err(e) => Err(e),
    }
}
fn active(base: &str, id: u32) -> Result<Option<Mode>> {
    let mut active = None;
    for mode in [Auto, Direct, Vpn] {
        let dir = path(&location(base, mode, id));
        let raw = match fs::read_to_string(dir.join("cgroup.events")) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound && !dir.try_exists()? => continue,
            Err(e) => return Err(e),
        };
        match raw.lines().find(|l| l.starts_with("populated ")) {
            Some("populated 0") => (),
            Some("populated 1") if active.is_none() => active = Some(mode),
            _ => return Err(io::Error::other("Неоднозначная активность игры")),
        }
    }
    Ok(active)
}
fn existing(old: Mode, desired: Mode, automatic: bool) -> Result<Selection> {
    check(
        automatic || old == desired,
        "У игры уже есть другой активный маршрут. Завершите её вместе с лаунчером перед сменой режима.",
    )?;
    Ok(Selection {
        mode: old,
        reason: "pinned",
    })
}
// A short status for the desktop, scoped to this transient unit. Only the
// kernel cgroup determines routing. A missing status must never change it.
// No addresses, command lines or application arguments are written.
fn note(base: &str, leaf: &str, id: u32, chosen: Selection, why: &str) -> Result<()> {
    use std::{
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
    };
    if chosen.reason == "pinned" {
        return Ok(());
    }
    let uid = fs::metadata("/proc/self")?.uid();
    let unit = base
        .strip_prefix(&format!(
            "user.slice/user-{uid}.slice/user@{uid}.service/app.slice/"
        ))
        .and_then(|u| u.strip_suffix(".service"))
        .filter(|s| {
            s.strip_prefix("joyboy-").is_some_and(|n| {
                (6..=12).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit())
            })
        })
        .ok_or_else(|| io::Error::other("Неверная группа"))?;
    let dir = PathBuf::from(format!("/run/user/{uid}/{unit}"));
    let st = dir.symlink_metadata()?;
    check(
        st.is_dir() && st.uid() == uid && st.mode() & 0o077 == 0,
        "Нет каталога сеанса",
    )?;
    let to = dir.join(format!("game-{id}"));
    // The per-game lock is held, and the previous group is empty. Invalidate
    // old evidence even if writing the new status fails.
    match fs::remove_file(&to) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let reason = if why == "viavpn" {
        "via"
    } else {
        chosen.reason
    };
    let ino = path(leaf).metadata()?.ino();
    let tmp = dir.join(format!("game-{id}.next-{}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)?;
    writeln!(f, "v1 {ino} {} {reason}", chosen.mode.name())?;
    drop(f);
    fs::rename(tmp, to)
}
/// Called by joy-shell, never by any watchdog. The per-AppID mutex is held
/// through moving the launcher into its leaf, closing the simultaneous-start race.
pub fn assign(
    base: &str,
    app: Option<u32>,
    automatic: bool,
    desired: Mode,
    why: &str,
    enabled: bool,
) -> Result<Mode> {
    let Some(id) = app.filter(|_| enabled) else {
        enter(&format!("{base}/{}", desired.name()))?;
        return Ok(desired);
    };
    let lockdir = location(base, Auto, id);
    ensure(&lockdir)?;
    let guard = fs::File::open(path(&lockdir))?;
    guard.lock()?;
    let choice = if let Some(mode) = active(base, id)? {
        existing(mode, desired, automatic)?
    } else if automatic && desired != Vpn {
        let signals = profile(why);
        select(desired, &signals, |m, s| {
            enter(&format!("{base}/{}", m.name()))?;
            let start = Instant::now();
            let reply = s.check(m);
            let status = reply
                .err()
                .map(Failure::label)
                .unwrap_or_else(|| "ok".into());
            eprintln!(
                "game-probe {} {} {status} ms={}",
                s.name(),
                m.name(),
                start.elapsed().as_millis()
            );
            Ok(reply)
        })?
    } else {
        Selection {
            mode: desired,
            reason: "fixed",
        }
    };
    let leaf = location(base, choice.mode, id);
    ensure(&leaf)?;
    if note(base, &leaf, id, choice, why).is_err() {
        eprintln!("Не удалось записать статус предпусковой проверки");
    }
    enter(&leaf)?;
    drop(guard);
    eprintln!("game-route {id} {} {}", choice.mode.name(), choice.reason);
    if choice.reason == "unconfirmed" {
        eprintln!("Не удалось подтвердить другой рабочий маршрут. Исходное правило сохранено.");
    }
    Ok(choice.mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Failure::*;
    #[test]
    fn preflight_cases() {
        let ok = Ok(());
        for (answers, want) in [
            (vec![ok], (Auto, "verified")),
            (vec![Err(Timeout), ok], (Auto, "verified")),
            (vec![Err(Network), Err(Timeout), ok], (Vpn, "vpn-preflight")),
            (
                vec![Err(Timeout), Err(Timeout), Err(Timeout), Err(Timeout)],
                (Auto, "unconfirmed"),
            ),
            (
                vec![Err(Timeout), Err(Timeout), Err(Timeout), ok],
                (Vpn, "vpn-preflight"),
            ),
            (vec![Err(Dns)], (Auto, "unconfirmed")),
            (vec![Err(Identity)], (Auto, "unconfirmed")),
            (vec![Err(Protocol)], (Auto, "unconfirmed")),
            (vec![Err(Status(403))], (Auto, "unconfirmed")),
            (vec![Err(Status(429))], (Auto, "unconfirmed")),
            (vec![Err(Timeout), Err(Status(403))], (Auto, "unconfirmed")),
        ] {
            let mut list = answers.into_iter();
            let result = select(Auto, &[Signal::Udp], |_, _| Ok(list.next().unwrap())).unwrap();
            assert_eq!((result.mode, result.reason), want);
            assert!(list.next().is_none());
        }
    }
    #[test]
    fn no_partial_fallback_for_launcher() {
        let profile = profile("Blizzard/Overwatch");
        assert_eq!(profile.len(), 2);
        let mut order = Vec::new();
        let choice = select(Direct, &profile, |m, s| {
            order.push((m, s.name()));
            Ok(if m == Direct || s == Signal::Udp {
                Err(Timeout)
            } else {
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(choice.mode, Direct);
        assert_eq!(
            order,
            vec![
                (Direct, "https"),
                (Direct, "https"),
                (Vpn, "https"),
                (Vpn, "udp"),
                (Vpn, "udp")
            ]
        );
        let ok = select(Direct, &profile, |m, s| {
            Ok(if m == Direct && s == Signal::Udp {
                Err(Timeout)
            } else {
                Ok(())
            })
        })
        .unwrap();
        assert_eq!(ok.mode, Vpn);
    }
    #[test]
    fn slow_vpn_service_is_retried_but_explicit_rejection_is_final() {
        let profile = profile("Rockstar");
        for (error, mode, count) in [
            (Timeout, Vpn, 3),
            (Status(429), Direct, 1),
            (Identity, Direct, 1),
        ] {
            let mut attempts = 0;
            let chosen = select(Direct, &profile, |m, _| {
                if m == Direct {
                    return Ok(Err(Network));
                }
                attempts += 1;
                Ok(if attempts == 1 { Err(error) } else { Ok(()) })
            })
            .unwrap();
            assert_eq!(chosen.mode, mode);
            assert_eq!(attempts, count);
        }
    }
    #[test]
    fn lock_is_sticky_and_never_weakens_explicit_rules() {
        for old in [Auto, Direct, Vpn] {
            for new in [Auto, Direct, Vpn] {
                assert_eq!(existing(old, new, true).unwrap().mode, old);
                assert_eq!(existing(old, new, false).is_ok(), old == new);
            }
        }
    }
}
