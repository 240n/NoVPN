//! Classify the executable passed to Steam/Proton before any game code runs.
//! No process polling and no writes to the prefix. Never evaluate launch options.
use crate::{Mode, assignments::id};
use std::{env, fs, io::Read, path::Path};

// Steam launches Overwatch without a separate Battle.net process. The game
// itself handles login, services and the match. Do not match by port or filename.
pub const OVERWATCH: u32 = 2_357_570;

const PREFIXES: &[(&str, &str)] = &[
    (
        "Rockstar",
        "Program Files/Rockstar Games/Launcher/Launcher.exe",
    ),
    (
        "EA",
        "Program Files/Electronic Arts/EA Desktop/EA Desktop/EADesktop.exe",
    ),
    ("EA", "Program Files (x86)/Origin/Origin.exe"),
    (
        "Ubisoft",
        "Program Files (x86)/Ubisoft/Ubisoft Game Launcher/UbisoftConnect.exe",
    ),
    (
        "Ubisoft",
        "Program Files (x86)/Ubisoft/Ubisoft Game Launcher/upc.exe",
    ),
    (
        "Battle.net",
        "Program Files (x86)/Battle.net/Battle.net Launcher.exe",
    ),
    (
        "Epic",
        "Program Files (x86)/Epic Games/Launcher/Portal/Binaries/Win64/EpicGamesLauncher.exe",
    ),
    (
        "Epic",
        "Program Files/Epic Games/Launcher/Portal/Binaries/Win64/EpicGamesLauncher.exe",
    ),
    ("GOG", "Program Files (x86)/GOG Galaxy/GalaxyClient.exe"),
    (
        "Paradox",
        "Program Files (x86)/Paradox Interactive/Launcher/bootstrapper-v2.exe",
    ),
];

fn prefix(app: u32, path: &Path) -> Option<&'static str> {
    if !path.is_absolute()
        || path.parent()?.file_name()? != "compatdata"
        || id(path.file_name()?.to_str()?) != Some(app)
    {
        return None;
    }
    let drive = path.join("pfx/drive_c");
    if !drive.is_dir() {
        return None;
    }
    PREFIXES
        .iter()
        .find_map(|&(name, file)| drive.join(file).is_file().then_some(name))
}

/// Parse the library index once per desktop refresh. Never retain it across
/// launches: a game may have moved or been updated in the meantime.
pub struct Libraries(Vec<std::path::PathBuf>);
impl Libraries {
    pub fn read(home: &Path) -> Self {
        let mut roots = Vec::new();
        for local in [".local/share/Steam/steamapps", ".steam/steam/steamapps"] {
            let Ok(root) = home.join(local).canonicalize() else {
                continue;
            };
            if roots.contains(&root) {
                continue;
            }
            roots.push(root.clone());
            let file = root.join("libraryfolders.vdf");
            if !file.is_file() {
                continue;
            }
            let mut buf = String::new();
            if fs::File::open(file)
                .and_then(|f| f.take(1024 * 1024).read_to_string(&mut buf))
                .is_err()
            {
                continue;
            }
            for raw in buf
                .lines()
                .filter_map(|s| s.trim().strip_prefix("\"path\""))
                .take(32)
            {
                let Some(p) = raw
                    .trim()
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                else {
                    continue;
                };
                let dir = Path::new(p).join("steamapps");
                if dir.is_absolute() && !roots.contains(&dir) {
                    roots.push(dir)
                }
            }
        }
        Self(roots)
    }
    /// Discover native game roots without scanning game files or prefix trees.
    /// Require both the manifest filename and its in-file AppID, reject
    /// escaping symlinks, absent libraries and ambiguous path components.
    pub fn directories(
        &self,
    ) -> std::io::Result<std::collections::BTreeMap<u32, Vec<std::path::PathBuf>>> {
        let mut result = std::collections::BTreeMap::new();
        for lib in &self.0 {
            let Ok(root) = lib.canonicalize() else {
                continue;
            };
            let common = root.join("common");
            if common.canonicalize().ok().as_ref() != Some(&common) {
                continue;
            }
            let Ok(files) = fs::read_dir(&root) else {
                continue;
            };
            for entry in files {
                let item = entry?;
                let key = item.file_name();
                let Some(n) = key
                    .to_str()
                    .and_then(|s| s.strip_prefix("appmanifest_"))
                    .and_then(|s| s.strip_suffix(".acf"))
                    .and_then(id)
                else {
                    continue;
                };
                if !item.file_type()?.is_file() || item.metadata()?.len() > 1024 * 1024 {
                    continue;
                }
                let mut raw = String::new();
                if fs::File::open(item.path())
                    .and_then(|f| f.take(1024 * 1024).read_to_string(&mut raw))
                    .is_err()
                {
                    continue;
                }
                let field = |tag: &str| {
                    raw.lines()
                        .filter_map(|line| line.trim().strip_prefix(tag))
                        .find_map(|s| s.trim().strip_prefix('"')?.strip_suffix('"'))
                };
                if field("\"appid\"").and_then(id) != Some(n) {
                    continue;
                }
                let Some(leaf) = field("\"installdir\"") else {
                    continue;
                };
                if matches!(leaf, "" | "." | "..")
                    || leaf.contains(['/', '\\', '"'])
                    || leaf.chars().any(char::is_control)
                {
                    continue;
                }
                let path = common.join(leaf);
                if path.is_dir() && path.canonicalize().ok().as_ref() == Some(&path) {
                    let paths = result.entry(n).or_insert_with(Vec::new);
                    if !paths.contains(&path) {
                        paths.push(path);
                    }
                }
            }
        }
        Ok(result)
    }
    fn installed(&self, app: u32) -> Option<&'static str> {
        let file = format!("appmanifest_{app}.acf");
        self.0.iter().find_map(|root| {
            if !root.join(&file).is_file() {
                return None;
            }
            prefix(app, &root.join("compatdata").join(app.to_string()))
        })
    }
    pub fn preview(&self, initial: (Mode, &'static str), app: u32) -> (Mode, &'static str) {
        resolve_with(initial, Some(app), || self.installed(app))
    }
}

fn identify(exe: &str) -> Option<&'static str> {
    let path = exe.replace('\\', "/").to_ascii_lowercase();
    let leaf = path.rsplit('/').next()?;
    if path.starts_with('-') || path.contains("://") || path.contains('=') || path.contains("/../")
    {
        return None;
    }
    match leaf {
        "playgtaiv.exe"
        | "playgtav.exe"
        | "playgtav_enhanced.exe"
        | "playrdr2.exe"
        | "rockstarsteamhelper.exe"
        | "rockstargameslauncher.exe" => Some("Rockstar"),
        "launcher.exe" | "launcherpatcher.exe"
            if path.ends_with(&format!("/rockstar games/launcher/{leaf}")) =>
        {
            Some("Rockstar")
        }
        "eadesktop.exe" | "ealauncher.exe" | "easteamproxy.exe" | "link2ea.exe" | "ealink.exe" => {
            Some("EA")
        }
        "origin.exe" if path.ends_with("/origin/origin.exe") => Some("EA"),
        "ubisoftconnect.exe" | "uplay.exe" | "uplaylauncher.exe" | "ubisoftgamelauncher.exe" => {
            Some("Ubisoft")
        }
        "upc.exe" if path.ends_with("/ubisoft game launcher/upc.exe") => Some("Ubisoft"),
        "battle.net.exe" | "battle.net launcher.exe" => Some("Battle.net"),
        "epicgameslauncher.exe" => Some("Epic"),
        "galaxyclient.exe" => Some("GOG"),
        "paradox launcher.exe" | "paradox launcher v2.exe" => Some("Paradox"),
        "launcherpatcher.exe" if path.ends_with("/2klauncher/launcherpatcher.exe") => Some("2K"),
        _ => None,
    }
}

// Only the first executable is eligible. A launcher name in a later argument,
// filename, URL or variable must not change the default route.
fn command(line: &str) -> Option<&'static str> {
    if line.len() > 65536 {
        return None;
    }
    let mut word = String::new();
    let mut target = true;
    let mut quoted = None;
    let mut chars = line.chars().chain([' ']).peekable();
    while let Some(c) = chars.next() {
        if quoted == Some(c) {
            quoted = None;
            continue;
        }
        if quoted.is_none() && matches!(c, '\'' | '"') {
            quoted = Some(c);
            continue;
        }
        if quoted.is_none() && ";&|<>\n".contains(c) {
            return None;
        }
        if c == '\\'
            && quoted != Some('\'')
            && chars
                .peek()
                .is_some_and(|x| matches!(x, ' ' | '\'' | '"' | '\\'))
        {
            word.push(chars.next()?);
            continue;
        }
        if quoted.is_none() && c.is_whitespace() {
            if word.to_ascii_lowercase().ends_with(".exe")
                && !word.starts_with('-')
                && !word.contains('=')
            {
                return target.then(|| identify(&word)).flatten();
            }
            if !word.is_empty() && !word.contains('=') {
                target = matches!(
                    word.rsplit('/').next().unwrap_or(""),
                    "exec"
                        | "wine"
                        | "wine64"
                        | "wine-preloader"
                        | "wine64-preloader"
                        | "waitforexitandrun"
                        | "run"
                        | "--"
                        | "env"
                );
            }
            word.clear();
        } else {
            word.push(c)
        }
    }
    None
}

fn resolve_with(
    initial: (Mode, &'static str),
    app: Option<u32>,
    lookup: impl FnOnce() -> Option<&'static str>,
) -> (Mode, &'static str) {
    if initial.0 != Mode::Auto {
        return initial;
    }
    match app {
        None => (Mode::Vpn, "unknown-id"),
        Some(OVERWATCH) => (Mode::Direct, "Blizzard/Overwatch"),
        Some(_) => lookup().map_or(initial, |name| (Mode::Direct, name)),
    }
}

pub fn resolve(
    initial: (Mode, &'static str),
    app: Option<u32>,
    line: &str,
    home: &Path,
) -> (Mode, &'static str) {
    resolve_with(initial, app, || {
        command(line).or_else(|| {
            let app = app?;
            if let Some(p) = env::var_os("STEAM_COMPAT_DATA_PATH")
                && !p.is_empty()
            {
                return prefix(app, Path::new(&p));
            }
            Libraries::read(home).installed(app)
        })
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blizzard_without_launcher() {
        let home = Path::new("/");
        for line in ["", "Overwatch.exe", "proton waitforexitandrun renamed.exe"] {
            assert_eq!(
                resolve((Mode::Auto, "default"), Some(OVERWATCH), line, home),
                (Mode::Direct, "Blizzard/Overwatch")
            );
        }
        assert_eq!(command("Overwatch.exe"), None);
        assert_eq!(
            resolve((Mode::Auto, "default"), None, "Overwatch.exe", home).0,
            Mode::Vpn
        );
    }
    #[test]
    fn blizzard_respects_overrides() {
        let home = Path::new("/");
        for (explicit, opts, global, expected) in [
            (None, "", "1 ", Mode::Direct),
            (None, "2357570=auto", "1 ", Mode::Direct),
            (None, "2357570=vpn", "1 ", Mode::Vpn),
            (None, "2357570=direct", "1 2357570", Mode::Vpn),
            (None, "", "0 ", Mode::Vpn),
            (Some(Mode::Vpn), "2357570=direct", "1 ", Mode::Vpn),
        ] {
            let id = Some(OVERWATCH);
            let initial = crate::decide(id, explicit, opts, global, home).unwrap();
            assert_eq!(resolve(initial, id, "Overwatch.exe", home).0, expected);
        }
    }
    #[test]
    fn token_matching() {
        for (s, k) in [
            (
                r#"/bin/sh wrapper -- proton waitforexitandrun "/Games/Grand Theft Auto IV/GTAIV/PlayGTAIV.exe" -a"#,
                "Rockstar",
            ),
            (
                r#"'C:\Program Files\Rockstar Games\Launcher\Launcher.exe'"#,
                "Rockstar",
            ),
            (r#"exec "/steam/EA Desktop/EADesktop.EXE""#, "EA"),
            (r#"wine 'Battle.net Launcher.exe'"#, "Battle.net"),
            ("UbisoftConnect.exe", "Ubisoft"),
            ("EpicGamesLauncher.exe", "Epic"),
            ("GalaxyClient.exe", "GOG"),
            ("'Paradox Launcher v2.exe'", "Paradox"),
            ("/Games/2KLauncher/LauncherPatcher.exe", "2K"),
        ] {
            assert_eq!(command(s), Some(k), "{s}")
        }
        for s in [
            "Launcher.exe",
            "/opt/Launcher.exe",
            "game.exe --foo EAlauncher.exe",
            "Launcher.exe.backup",
            "NotPlayGTAV.exe",
            "FOO=PlayGTAIV.exe game.exe",
            "game.exe 'Battle.net.exe'",
            "cmd.exe /c Launcher.exe",
            "'PlayGTAIV.exe",
            "--helper=PlayGTAIV.exe",
            "https://example.org/PlayGTAIV.exe",
            "foo; PlayGTAIV.exe",
            "upc.exe",
            "echo PlayGTAIV.exe",
            "/usr/bin/helper --input Battle.net.exe",
        ] {
            assert_eq!(command(s), None, "{s}")
        }
    }
    #[test]
    fn private_prefix() {
        let h = std::env::temp_dir().join(format!("launcher-test-{}", std::process::id()));
        fs::create_dir(&h).unwrap();
        let p = h.join("steamapps/compatdata/1234");
        let drive = p.join("pfx/drive_c");
        for &(name, file) in PREFIXES {
            let f = drive.join(file);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(&f, "fixture").unwrap();
            assert_eq!(prefix(1234, &p), Some(name));
            assert_eq!(prefix(99, &p), None);
            fs::remove_file(f).unwrap();
        }
        let steam = h.join(".local/share/Steam/steamapps");
        fs::create_dir_all(&steam).unwrap();
        fs::write(
            steam.join("libraryfolders.vdf"),
            format!("\"path\" \"{}\"", h.display()),
        )
        .unwrap();
        fs::write(drive.join(PREFIXES[0].1), "fixture").unwrap();
        assert_eq!(Libraries::read(&h).installed(1234), None);
        fs::write(h.join("steamapps/appmanifest_1234.acf"), "fixture").unwrap();
        assert_eq!(Libraries::read(&h).installed(1234), Some("Rockstar"));
        fs::remove_dir_all(h).unwrap();
    }
    #[test]
    fn priority() {
        for why in ["viavpn", "novpn-vpn", "session", "unknown-id"] {
            assert_eq!(
                resolve(
                    (Mode::Vpn, why),
                    Some(12210),
                    "PlayGTAIV.exe",
                    Path::new("/")
                ),
                (Mode::Vpn, why)
            )
        }
    }
}
