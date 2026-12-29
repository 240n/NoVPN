//! Build a Steam profile as the logged-in user. Only paths and enum values
//! cross the authenticated local control socket. No root library scan,
//! process polling, launch option, executable or desktop file modification.
use super::*;
use preference::Preference;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::FileTypeExt;
#[path = "../../src/apps/steam_tools.rs"]
mod steam_tools;

fn present() -> Result<bool> {
    let u = uid()?;
    match fs::symlink_metadata(format!("/run/novpn/apps-{u}.sock")) {
        Ok(m) => {
            check(
                m.file_type().is_socket() && m.uid() == u && m.mode() & 0o077 == 0,
                "Проверьте службу приложений NoVPN.",
            )?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum State {
    Absent,
    Unsupported,
    Off,
    Waiting,
    Degraded,
    DnsDown,
    On,
}
impl State {
    pub fn name(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Unsupported => "unsupported",
            Self::Off => "off",
            Self::Waiting => "waiting",
            Self::Degraded => "degraded",
            Self::DnsDown => "dns-down",
            Self::On => "on",
        }
    }
    pub fn available(self) -> bool {
        !matches!(self, Self::Absent | Self::Unsupported)
    }
}
fn request(profile: Option<&str>) -> Result<State> {
    let mut child = Command::new("/usr/local/bin/novpn")
        .args([
            "--apps",
            if profile.is_some() {
                "steam-sync"
            } else {
                "steam-state"
            },
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(data) = profile {
        let result = child.stdin.take().unwrap().write_all(data.as_bytes());
        if let Err(e) = result {
            let _ = child.wait();
            return Err(e);
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let reason = String::from_utf8_lossy(&out.stderr);
        let reason = if reason.contains("Только напрямую") {
            "У Steam включено «Только напрямую». Снимите строгое правило перед разделением."
        } else if reason.contains("ViaVPN") {
            "Для Steam задан обязательный ViaVPN."
        } else if reason.contains("BPF LSM") {
            "Для автоматического запуска требуется BPF LSM."
        } else {
            "Не удалось применить разделение. Проверьте службу NoVPN, VPN и прямой интерфейс."
        };
        return Err(io::Error::other(reason));
    }
    state(&out.stdout)
}
fn state(raw: &[u8]) -> Result<State> {
    match raw.strip_suffix(b"\n").unwrap_or(raw) {
        b"on" => Ok(State::On),
        b"off" => Ok(State::Off),
        b"waiting" => Ok(State::Waiting),
        b"degraded" => Ok(State::Degraded),
        b"dns-down" => Ok(State::DnsDown),
        b"unsupported" => Ok(State::Unsupported),
        _ => Err(io::Error::other("Некорректный ответ обработчика Steam.")),
    }
}
// The desktop gets the timer and the routing state in one local call.
// Older services still expose the state alone. No network test here.
pub(super) fn overview() -> Result<(State, u64)> {
    if present()?
        && let Ok(data) =
            out(Command::new("/usr/local/bin/novpn").args(["--apps", "steam-overview"]))
        && let Some((name, raw)) = data.split_once(' ')
        && let Ok(ttl @ 0..=600) = raw.parse::<u64>()
    {
        return Ok((state(name.as_bytes())?, ttl));
    }
    status().map(|state| (state, 0))
}
// Optional, read-only snapshot for the desktop. An outdated worker or a lost
// table must not change the routing status, approval or launch permissions.
pub(super) fn protection() -> Option<(meter::Protection, serde_json::Value)> {
    if let Ok(data) = out(Command::new("/usr/local/bin/novpn").args(["--apps", "steam-denials"])) {
        return parse_protection(&data);
    }
    // A previous worker may still be serving this user during an upgrade.
    let data = out(Command::new("/usr/local/bin/novpn").args(["--apps", "steam-stats"])).ok()?;
    Some((
        meter::breakdown(serde_json::from_str(&data).ok()?)?,
        serde_json::Value::Null,
    ))
}
fn parse_protection(data: &str) -> Option<(meter::Protection, serde_json::Value)> {
    use serde_json::Value;
    let Value::Object(mut snapshot) = serde_json::from_str(data).ok()? else {
        return None;
    };
    let counts = serde_json::from_value(snapshot.remove("counts")?).ok()?;
    let reasons = snapshot
        .remove("reasons")
        .filter(Value::is_object)
        .unwrap_or(Value::Null);
    Some((meter::breakdown(counts)?, reasons))
}
pub(super) fn status() -> Result<State> {
    if present()? {
        return request(None);
    }
    if fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|lsm| !lsm.trim().split(',').any(|name| name == "bpf"))
    {
        return Ok(State::Unsupported);
    }
    Ok(State::Absent)
}
fn add_path(paths: &mut BTreeSet<PathBuf>, p: &Path) -> Result<()> {
    let path = match p.canonicalize() {
        Ok(path) => path,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let m = path.metadata()?;
    check(
        m.is_file() && m.mode() & 0o111 != 0 && m.mode() & 0o6000 == 0,
        "Проверьте исполняемый файл Steam.",
    )?;
    paths.insert(path);
    Ok(())
}
fn paths(home: &Path) -> Result<BTreeSet<PathBuf>> {
    let mut entries = BTreeSet::new();
    for path in [
        "/usr/bin/steam",
        "/usr/bin/steam-runtime",
        "/usr/bin/steam-native",
        "/usr/lib/steam/steam",
        "/usr/games/steam",
    ] {
        add_path(&mut entries, Path::new(path))?;
    }
    for root in [
        ".local/share/Steam",
        ".steam/root",
        ".steam/steam",
        ".steam/debian-installation",
    ] {
        for exe in ["steam.sh", "ubuntu12_32/steam", "ubuntu12_64/steam"] {
            add_path(&mut entries, &home.join(root).join(exe))?;
        }
    }
    check(!entries.is_empty(), "Не найден нативный клиент Steam.")?;
    Ok(entries)
}
fn key(p: &Path) -> Result<&str> {
    let s = p
        .to_str()
        .ok_or_else(|| io::Error::other("Нужен путь в UTF-8."))?;
    check(
        p.is_absolute() && s.len() < 255 && !s.chars().any(char::is_control),
        "Проверьте путь к Steam или библиотеке.",
    )?;
    Ok(s)
}
/// Steam also writes appmanifests for its shared compatibility tools. Only
/// register an absolute, executable Proton entry point, never a directory-wide
/// game rule for a runtime. This probe runs as the desktop user.
fn proton_entry(root: &Path) -> Option<PathBuf> {
    let dir = root.canonicalize().ok()?;
    let entry = dir.join("proton");
    let file = entry.symlink_metadata().ok()?;
    if !file.is_file()
        || file.mode() & 0o111 == 0
        || file.mode() & 0o6000 != 0
        || !dir.join("files/bin/wineserver").is_file()
        || key(&entry).is_err()
    {
        return None;
    }
    Some(entry)
}
fn shared_tool(root: &Path) -> bool {
    let name = root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    steam_tools::reserved(name)
        || root.join("toolmanifest.vdf").is_file()
        || root.join("proton").symlink_metadata().is_ok()
}
fn other_runners(home: &Path) -> BTreeSet<PathBuf> {
    let mut result = BTreeSet::new();
    for dir in [
        Path::new("/opt/proton"),
        Path::new("/usr/share/steam/proton"),
    ] {
        if let Some(p) = proton_entry(dir) {
            result.insert(p);
        }
    }
    for path in [
        home.join(".local/share/Steam/compatibilitytools.d"),
        home.join(".steam/root/compatibilitytools.d"),
        home.join(".steam/steam/compatibilitytools.d"),
        home.join(".steam/debian-installation/compatibilitytools.d"),
        PathBuf::from("/usr/share/steam/compatibilitytools.d"),
    ] {
        if let Ok(roots) = fs::read_dir(path) {
            for item in roots.flatten().take(128) {
                if let Some(p) = proton_entry(&item.path()) {
                    result.insert(p);
                }
            }
        }
    }
    result
}
fn compile(
    p: &Preference,
    home: &Path,
    entries: BTreeSet<PathBuf>,
    global: &str,
) -> Result<String> {
    if !p.enabled {
        return Ok("off\n".into());
    }
    let mut buf = format!(
        "on\t{}\n",
        if global.starts_with("1 ") {
            "auto"
        } else {
            "vpn"
        }
    );
    for entry in entries {
        buf.push_str(&format!("steam\t{}\n", key(&entry)?));
    }
    let libraries = launchers::Libraries::read(home);
    let dirs = libraries.directories()?;
    let mut ids: BTreeSet<u32> = dirs
        .keys()
        .copied()
        .chain(p.games.keys().copied())
        .collect();
    ids.insert(launchers::OVERWATCH);
    for value in global.split_whitespace().skip(1) {
        ids.insert(id(value).ok_or_else(|| io::Error::other("Проверьте исключения Steam."))?);
    }
    let saved = home.join(".local/share/novpn/steam");
    if saved.is_dir() {
        for file in fs::read_dir(saved)?.take(4097) {
            if let Some(key) = file?.file_name().to_str().and_then(id) {
                ids.insert(key);
            }
        }
    }
    let mut folders = BTreeMap::new();
    let mut runners = other_runners(home);
    for app in ids {
        let choice = match p.games.get(&app) {
            Some(m) => format!("{app}={}", m.name()),
            None => String::new(),
        };
        let base = decide(Some(app), None, &choice, global, home)?;
        let (mode, _) = libraries.preview(base, app);
        if mode != Mode::Auto {
            buf.push_str(&format!("id-{}\t{app}\n", mode.name()))
        }
        if let Some(roots) = dirs.get(&app) {
            for root in roots {
                if let Some(runner) = proton_entry(root) {
                    runners.insert(runner);
                    continue;
                }
                if shared_tool(root) {
                    continue;
                }
                let folder = key(root)?;
                folders
                    .entry(folder)
                    .and_modify(|previous| {
                        if *previous != mode {
                            *previous = Mode::Vpn
                        }
                    })
                    .or_insert(mode);
            }
        }
    }
    for runner in runners {
        buf.push_str(&format!("proton\t{}\n", key(&runner)?));
    }
    for (folder, mode) in folders {
        buf.push_str(&format!("dir-{}\t{folder}\n", mode.name()))
    }
    check(buf.len() <= 256 * 1024, "В профиле слишком много игр.")?;
    Ok(buf)
}
pub(super) fn sync(p: &Preference) -> Result<Option<bool>> {
    let installed =
        env::current_exe().is_ok_and(|exe| exe == Path::new("/usr/local/lib/novpn/joy-boy"));
    if !present()? {
        check(
            !installed,
            "Обработчик приложений не включён в этой сессии.",
        )?;
        return Ok(None);
    }
    let msg = if p.enabled {
        let home = PathBuf::from(var("HOME")?);
        compile(p, &home, paths(&home)?, &settings()?)?
    } else {
        "off\n".to_owned()
    };
    let confirmed = match request(Some(&msg))? {
        State::On => true,
        State::Off => false,
        State::Unsupported if installed => {
            return Err(io::Error::other(
                "Для автоматического запуска требуется BPF LSM.",
            ));
        }
        State::Unsupported => return Ok(None),
        _ => return Err(io::Error::other("Нет подтверждения изменения профиля.")),
    };
    check(
        confirmed == p.enabled,
        "Ядро не подтвердило состояние разделения.",
    )?;
    Ok(Some(confirmed))
}
pub(super) fn command(sync_now: bool) -> Result<serde_json::Value> {
    if sync_now {
        preference::refresh(true)?;
    }
    let saved = preference::read()?;
    let current = status()?;
    Ok(
        serde_json::json!({"schema":1,"version":env!("CARGO_PKG_VERSION"),"available":current.available(),
        "enabled":matches!(current,State::On|State::Degraded|State::DnsDown),"waiting":current==State::Waiting,
        "state":current.name(),"preference":saved.enabled}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_protection_snapshot_cannot_change_or_abort_the_plan() {
        for malformed in [
            "",
            "false",
            "null",
            "[]",
            "42",
            "{}",
            r#"{"counts":[[1,49],[2,51],[0,0]]}"#,
            r#"{"counts":[[2,"46"],[0,0],[0,0]]}"#,
        ] {
            assert!(parse_protection(malformed).is_none());
        }
        let (totals, reasons) = parse_protection(
            r#"{"counts":[[3,356],[1,196],[4,784]],"reasons":{"ipv6_vpn_syn":[2,160]}}"#,
        )
        .unwrap();
        assert_eq!(totals, [[1, 196], [4, 784], [2, 160]]);
        assert_eq!(reasons["ipv6_vpn_syn"], serde_json::json!([2, 160]));
        for fallback in [
            r#"{"counts":[[3,356],[1,196],[4,784]]}"#,
            r#"{"counts":[[3,356],[1,196],[4,784]],"reasons":12}"#,
        ] {
            assert_eq!(
                parse_protection(fallback),
                Some((totals, serde_json::Value::Null))
            );
        }
    }
    #[test]
    fn shared_runners_do_not_become_game_rules() {
        use std::os::unix::fs::PermissionsExt;
        let home = env::temp_dir().join(format!("joy-tools-{}", process::id()));
        let steam = home.join(".local/share/Steam");
        let library = steam.join("steamapps");
        let common = library.join("common");
        for (n, title) in [
            (91, "Proton - Experimental"),
            (92, "SteamLinuxRuntime_sniper"),
            (93, "Proton 10.0"),
            (94, "Proton Drive Racing"),
            (95, "Unknown Tool"),
        ] {
            fs::create_dir_all(common.join(title)).unwrap();
            fs::write(
                library.join(format!("appmanifest_{n}.acf")),
                format!("\"appid\" \"{n}\"\n\"installdir\" \"{title}\"\n"),
            )
            .unwrap();
        }
        fs::write(common.join("Unknown Tool/toolmanifest.vdf"), "").unwrap();
        let roots = [
            common.join("Proton - Experimental"),
            steam.join("compatibilitytools.d/GE-Proton"),
        ];
        for root in &roots {
            fs::create_dir_all(root.join("files/bin")).unwrap();
            fs::write(root.join("files/bin/wineserver"), "").unwrap();
            fs::write(root.join("proton"), "#!fake").unwrap();
            fs::set_permissions(root.join("proton"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let p = Preference {
            enabled: true,
            revision: 1,
            games: [(94, Mode::Direct)].into(),
        };
        let value = compile(&p, &home, ["/usr/bin/steam".into()].into(), "1 ").unwrap();
        for root in roots {
            assert!(value.contains(&format!("proton\t{}/proton\n", root.display())));
        }
        let folders: Vec<_> = value.lines().filter(|s| s.starts_with("dir-")).collect();
        assert_eq!(
            folders,
            [format!(
                "dir-direct\t{}/Proton Drive Racing",
                common.display()
            )]
        );
        fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn incomplete_or_unsafe_proton_is_not_registered() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = env::temp_dir().join(format!("joy-invalid-{}", process::id()));
        fs::create_dir_all(root.join("files/bin")).unwrap();
        let file = root.join("proton");
        fs::write(&file, "x").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(proton_entry(&root).is_none());
        fs::write(root.join("files/bin/wineserver"), "x").unwrap();
        for mode in [0o600, 0o4755, 0o2755] {
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            assert!(proton_entry(&root).is_none() && shared_tool(&root));
        }
        fs::remove_file(&file).unwrap();
        symlink("/bin/sh", &file).unwrap();
        assert!(proton_entry(&root).is_none() && shared_tool(&root));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn directory_rules_and_vpn_precedence() {
        let home = env::temp_dir().join(format!("joy-manifest-{}", process::id()));
        let root = home.join(".local/share/Steam/steamapps");
        fs::create_dir_all(root.join("common/My Game")).unwrap();
        fs::write(
            root.join("appmanifest_91.acf"),
            "\"appid\" \"91\"\n\"installdir\" \"My Game\"\n",
        )
        .unwrap();
        fs::write(
            root.join("appmanifest_92.acf"),
            "\"appid\" \"91\"\n\"installdir\" \"../Bad\"\n",
        )
        .unwrap();
        let p = Preference {
            enabled: true,
            revision: 1,
            games: [(91, Mode::Direct)].into(),
        };
        let value = compile(&p, &home, ["/usr/bin/steam".into()].into(), "1 91").unwrap();
        assert!(
            value.contains("id-vpn\t91\n")
                && value.contains("dir-vpn\t")
                && value.contains("id-direct\t2357570\n")
        );
        assert!(!value.contains("Bad"));
        fs::remove_dir_all(&home).unwrap();
    }
}
