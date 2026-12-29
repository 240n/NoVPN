//! Independent, atomically replaceable Steam policy. Never turn a basename,
//! an arbitrary runner or an untrusted AppID alone into a bypass rule.
use super::{control, linux, PATH_CAP, STRICT};
use crate::{assignments::id, invalid, support};
use std::{
    collections::BTreeMap,
    fs, io,
    os::fd::{AsRawFd, OwnedFd},
    path::Path,
};

pub(super) const CLIENT: i32 = 4;
pub(super) const AUTO: i32 = 5;
pub(super) const DIRECT: i32 = 6;
pub(super) const VPN: i32 = 7;
/// Pending exec only. Not a network role.
pub(super) const PROTON: i32 = 8;
pub(super) const TAG: i32 = 0x4a420000;
pub(super) const MAX: usize = 256 * 1024;
const CAPACITY: u32 = 4096;
const LIMIT: usize = 4096;
pub(super) const FILES: &[&str] = &["steam", "guard", "nv_split", "nv_split_ipc", "nv_proton"];
pub(super) const OFF: &str = "off\n";

#[derive(Default, Debug)]
pub(super) struct Profile {
    pub(super) enabled: bool,
    pub(super) keys: BTreeMap<String, i32>,
}

fn class(name: &str) -> io::Result<i32> {
    match name {
        "auto" => Ok(AUTO),
        "direct" => Ok(DIRECT),
        "vpn" => Ok(VPN),
        _ => Err(invalid()),
    }
}
impl Profile {
    pub(super) fn parse(text: &str) -> io::Result<Self> {
        if text == OFF {
            return Ok(Self::default());
        }
        if text.len() > MAX || !text.ends_with('\n') {
            return Err(invalid());
        }
        let mut lines = text.lines();
        let fallback = match lines.next() {
            Some("on\tauto") => AUTO,
            Some("on\tvpn") => VPN,
            _ => return Err(invalid()),
        };
        let mut keys = BTreeMap::new();
        let mut clients = 0;
        // File paths start with '/', group prefixes with 'a'. The two
        // namespaces cannot overlap. Include the separator after every ID.
        keys.insert("app-steam-app".into(), fallback);
        for line in lines {
            let (operation, value) = line.split_once('\t').ok_or_else(invalid)?;
            let (key, mode) = match operation {
                "proton" => {
                    let path = control::exact(value)?;
                    if path.file_name().and_then(|v| v.to_str()) != Some("proton") {
                        return Err(invalid());
                    }
                    (format!("{value}\0"), PROTON)
                }
                "steam" => {
                    let path = control::exact(value)?;
                    if !matches!(
                        path.file_name().and_then(|p| p.to_str()),
                        Some(
                            "steam"
                                | "steam.sh"
                                | "bin_steam.sh"
                                | "steam-runtime"
                                | "steam-native"
                                | "steam32"
                                | "steam64"
                                | "steam-launcher"
                        )
                    ) {
                        return Err(io::Error::other("Нужен проверенный путь клиента Steam."));
                    }
                    clients += 1;
                    (format!("{value}\0"), CLIENT)
                }
                _ => {
                    let (kind, mode) = operation.split_once('-').ok_or_else(invalid)?;
                    let key = match kind {
                        "id" => format!(
                            "app-steam-app{}-",
                            id(value)
                                .filter(|n| *n != 0 && n.to_string() == value)
                                .ok_or_else(invalid)?
                        ),
                        "dir" => {
                            control::exact(value)?;
                            let (_, game) = value
                                .rsplit_once("/steamapps/common/")
                                .ok_or_else(invalid)?;
                            if game.contains('/') || value.len() + 1 >= PATH_CAP {
                                return Err(invalid());
                            }
                            format!("{value}/")
                        }
                        _ => return Err(invalid()),
                    };
                    let mut role = class(mode)?;
                    if kind == "dir"
                        && super::steam_tools::reserved(
                            value.rsplit('/').next().unwrap_or_default(),
                        )
                    {
                        // Cold restore of a 0.4.0 snapshot. Its directory-wide
                        // runtime policy cannot identify the game. Keep this
                        // path in VPN until the user service rebuilds it.
                        role = VPN;
                    }
                    (key, role)
                }
            };
            if keys.insert(key, mode).is_some() || keys.len() > LIMIT {
                return Err(invalid());
            }
        }
        if clients == 0
            || clients > 32
            || keys.iter().any(|(path, &role)| {
                role == PROTON
                    && path
                        .strip_suffix("proton\0")
                        .is_some_and(|root| keys.contains_key(root))
            })
        {
            return Err(invalid());
        }
        Ok(Self {
            enabled: true,
            keys,
        })
    }
    pub(super) fn check(&self, books: &BTreeMap<std::path::PathBuf, i32>) -> io::Result<()> {
        for (key, kind) in &self.keys {
            if *kind == CLIENT
                && books.get(Path::new(key.trim_end_matches('\0'))) == Some(&super::VIA)
            {
                return Err(io::Error::other("Для Steam задан обязательный ViaVPN."));
            }
            if *kind == CLIENT && books.get(Path::new(key.trim_end_matches('\0'))) == Some(&STRICT)
            {
                return Err(io::Error::other("Для Steam уже задано «Только напрямую». Снимите строгое правило перед разделением."));
            }
        }
        Ok(())
    }
    fn map(&self) -> io::Result<OwnedFd> {
        let fd = linux::map("nv_profile", 11, (PATH_CAP + 4) as u32, 4, CAPACITY, 1)?;
        for (path, mode) in &self.keys {
            let mut k = [0u8; PATH_CAP + 4];
            k[..4].copy_from_slice(&((path.len() * 8) as u32).to_ne_bytes());
            k[4..4 + path.len()].copy_from_slice(path.as_bytes());
            linux::update(&fd, &k, &mode.to_ne_bytes())?;
        }
        Ok(fd)
    }
}
pub(super) fn index() -> io::Result<OwnedFd> {
    linux::rule_index(&Profile::default().map()?)
}
fn path(uid: u32) -> String {
    format!("/etc/novpn-apps/{uid}.steam")
}
pub(super) fn disable_unavailable(uid: u32) -> io::Result<String> {
    if stored(uid)? != OFF {
        support::store(&path(uid), OFF, 0o600)?;
    }
    Ok(status(false))
}
pub(super) fn stored(uid: u32) -> io::Result<String> {
    match fs::read_to_string(path(uid)) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(OFF.into()),
        other => other,
    }
}
pub(super) fn active(dir: &Path) -> io::Result<bool> {
    let index = linux::get(&dir.join("steam"))?;
    match linux::lookup::<4>(&index, &0u32.to_ne_bytes()) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
pub(super) fn publish(uid: u32, dir: &Path, text: &str, restore: bool) -> io::Result<String> {
    let policy = Profile::parse(text)?;
    let index = linux::get(&dir.join("steam"))?;
    let old = stored(uid)?;
    let live = active(dir)?;
    let needs_proton = policy.keys.values().any(|&v| v == PROTON);
    let link = dir.join("nv_proton");
    let linked = link.try_exists()?;
    let missing = needs_proton && !linked;
    // A file change notification often reflects an unrelated Steam
    // download. Keep unchanged policy refreshes off the network/control
    // path. Explicit repair and cold activation always do the full check.
    if !restore
        && needs_proton == linked
        && text == old
        && policy.enabled == live
        && (!live
            || dir.join("guard").exists()
                && super::dataplane::initialized(dir)?
                && super::dataplane::complete(dir)?
                && super::resolver::running(uid)?)
    {
        return Ok(status(live));
    }
    let first = policy.enabled && !dir.join("guard").exists();
    let next = policy.enabled.then(|| policy.map()).transpose()?;
    if policy.enabled {
        let rules = linux::get(&dir.join("index"))?;
        let (_, map) = super::current(dir, &rules)?.ok_or_else(invalid)?;
        policy.check(&control::active(&map)?)?;
    }
    // A newly attached hook must not survive a failed transaction. On
    // disable, first retire the old map so no new task can request the hook.
    if missing {
        super::proton::attach(dir, &index)?;
    }
    let committed = (|| {
        if policy.enabled {
            if let Err(e) = super::dataplane::ready(uid, dir) {
                // The first user switch may precede the VPN login. Accept
                // only a known missing tunnel as a pending initial activation.
                let cold = !super::dataplane::initialized(dir)?;
                if !(cold && (e.kind() == io::ErrorKind::NotConnected || restore && !live)) {
                    return Err(e);
                }
                eprintln!("Ожидаем VPN. Сокеты профиля Steam закрыты до подтверждения сети. {e}");
            }
        }
        if !restore && text == old && policy.enabled == live {
            return Ok(status(live));
        }
        // The disk record is a boot-time snapshot. No app-provided path is
        // opened by this worker. A failed BPF commit restores the old record.
        if !restore {
            if let Err(e) = support::store(&path(uid), text, 0o600) {
                if first {
                    super::dataplane::cancel_first(dir)?;
                }
                if stored(uid).is_ok_and(|s| s != old) {
                    support::store(&path(uid), &old, 0o600)?;
                }
                return Err(e);
            }
        }
        let result = if let Some(fd) = next {
            linux::update(&index, &0u32.to_ne_bytes(), &fd.as_raw_fd().to_ne_bytes())
        } else if live {
            linux::clear_index(&index)
        } else {
            Ok(())
        };
        if let Err(e) = result {
            if first {
                super::dataplane::cancel_first(dir)?;
            }
            if !restore {
                support::store(&path(uid), &old, 0o600)?;
            }
            return Err(e);
        }
        Ok(status(policy.enabled))
    })();
    if (missing && committed.is_err()) || (!needs_proton && linked && committed.is_ok()) {
        support::unlink(&link)?;
    }
    committed
}
pub(super) fn status(enabled: bool) -> String {
    if enabled {
        "on\n".into()
    } else {
        "off\n".into()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_entry_is_distinct_from_the_game_directory() {
        let header = "on\tauto\nsteam\t/usr/bin/steam\n";
        let root = "/home/test/steamapps/common/Proton - Experimental";
        let profile = format!(
            "{header}proton\t{root}/proton\ndir-direct\t/home/test/steamapps/common/Game\n"
        );
        let p = Profile::parse(&profile).unwrap();
        assert_eq!(p.keys[&format!("{root}/proton\0")], PROTON);
        assert!(!p.keys.contains_key(&format!("{root}/")));
        assert!(Profile::parse(&format!("{profile}dir-auto\t{root}\n")).is_err());
        for path in [
            "proton",
            "/x/../proton",
            "/x//proton",
            "/x/proton.exe",
            "/opt/Proton",
            "/opt/proton/",
            "/x/proton\nproton\t/x/proton",
        ] {
            assert!(Profile::parse(&format!("{header}proton\t{path}\n")).is_err());
        }
        assert!(Profile::parse("on\tauto\nproton\t/opt/proton\n").is_err());
    }
    #[test]
    fn old_runtime_wide_actions_are_not_restored_as_direct() {
        for action in ["direct", "auto", "vpn"] {
            for name in [
                "Proton - Experimental",
                "Proton 9.0",
                "SteamLinuxRuntime_sniper",
                "Steamworks Shared",
            ] {
                let path = format!("/lib/steamapps/common/{name}");
                let profile = format!("on\tauto\nsteam\t/bin/steam\ndir-{action}\t{path}\n");
                assert_eq!(
                    Profile::parse(&profile).unwrap().keys[&format!("{path}/")],
                    VPN
                );
            }
        }
    }
    #[test]
    fn exact_paths_and_scoped_game_keys() {
        let text="on\tauto\nsteam\t/usr/bin/steam\nid-vpn\t42\ndir-direct\t/mnt/steamapps/common/A Game\n";
        let p = Profile::parse(text).unwrap();
        assert_eq!(p.keys["/usr/bin/steam\0"], CLIENT);
        assert_eq!(p.keys["app-steam-app42-"], VPN);
        assert_eq!(p.keys["/mnt/steamapps/common/A Game/"], DIRECT);
        for bad in [
            "steam\t/bin/sh",
            "id-auto\t42",
            "id-auto\t042",
            "dir-auto\t/",
            "dir-auto\t/x/steamapps/common/Tool/bin",
            "id-auto\t0",
            "id-vpn\t123\nid-auto\t123",
            "steam\t/../steam",
            "steam\t/usr/bin/steam",
        ] {
            assert!(Profile::parse(&format!("{text}{bad}\n")).is_err(), "{bad}");
        }
        assert!(p
            .check(&[("/usr/bin/steam".into(), STRICT)].into())
            .is_err());
    }
}
