//! Keep a native Chromium launch in the slice chosen by NoVPN.
//! Older Chromium checks for an empty FLATPAK_SANDBOX_DIR key. Recent
//! browsers instead request app-<portal id>-<pid>.scope. Have systemd create
//! that very scope in our slice before exec. Never spoof FLATPAK_ID or SNAP.
use std::{
    env,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
};

const HINT: &str = "FLATPAK_SANDBOX_DIR";
const OWNER: &str = "NOVPN_ELECTRON_HINT";
const CHROME: &str = "com.google.Chrome";
const CHROMIUM: &str = "org.chromium.Chromium";

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Launch {
    Plain,
    Electron,
    Browser(String),
}

pub(super) fn valid_id(s: &str) -> bool {
    s.len() <= 160
        && s.split('.').all(|part| {
            part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        })
}

pub(super) fn unit_pid(unit: &str) -> Option<u32> {
    let (id, pid) = unit
        .strip_prefix("app-")?
        .strip_suffix(".scope")?
        .rsplit_once('-')?;
    if !valid_id(id) || pid.starts_with('0') {
        return None;
    }
    crate::groups::number(pid)
}

pub(super) fn unit(id: &str) -> String {
    format!("--unit=app-{id}-{}.scope", std::process::id())
}

fn executable(p: &Path) -> bool {
    p.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}
fn resolve(exe: &OsStr, path: Option<OsString>) -> Option<PathBuf> {
    let file = if exe.as_encoded_bytes().contains(&b'/') {
        PathBuf::from(exe)
    } else {
        env::split_paths(&path?)
            .map(|root| root.join(exe))
            .find(|p| executable(p))?
    };
    fs::canonicalize(file).ok()
}

// Look for packaged runtime files, not a catalog of applications.
fn distribution(dir: &Path) -> Option<Launch> {
    if !dir.join("chrome_100_percent.pak").is_file()
        || !(dir.join("icudtl.dat").is_file()
            || (dir.join("v8_context_snapshot.bin").is_file()
                && dir.join("resources.pak").is_file()))
    {
        return None;
    }
    let resources = dir.join("resources");
    if ["app.asar", "app/package.json", "default_app.asar"]
        .iter()
        .any(|f| resources.join(f).is_file())
    {
        return Some(Launch::Electron);
    }
    if !dir.join("resources.pak").is_file()
        || !["chrome", "chromium", "chromium-browser"]
            .iter()
            .any(|f| executable(&dir.join(f)))
    {
        return None;
    }
    let google = dir.join("google-chrome").is_file()
        || dir.join("google-chrome-beta").is_file()
        || dir.join("google-chrome-unstable").is_file()
        || dir.join("google-chrome-canary").is_file();
    let base = if google { CHROME } else { CHROMIUM };
    let channel = match small_file(&dir.join("CHROME_VERSION_EXTRA"), 64)
        .as_deref()
        .map(str::trim)
    {
        Some("beta") => ".beta",
        Some("unstable") => ".unstable",
        Some("canary") => ".canary",
        _ => "",
    };
    Some(Launch::Browser(format!("{base}{channel}")))
}

fn small_file(file: &Path, max: u64) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    if !file
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() > 0 && m.len() <= max)
    {
        return None;
    }
    // A replacement FIFO must not hang the launcher.
    const O_NONBLOCK: i32 = 0o4000; // Linux fcntl.h
    let f = File::options()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(file)
        .ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    f.take(max + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= max).then_some(text)
}

// Read only short exec wrappers. Never interpret shell syntax, invoke a
// discovery command, or walk user-selected directories recursively.
fn wrapper(file: &Path, depth: u8) -> Option<Launch> {
    if depth == 0 {
        return None;
    }
    let script = small_file(file, 8192)?;
    if !script.starts_with("#!") {
        return None;
    }
    for line in script
        .lines()
        .filter_map(|s| s.trim_start().strip_prefix("exec "))
        .take(4)
    {
        let line = line.trim_start();
        let token = match line.as_bytes().first() {
            Some(b'"' | b'\'') => line[1..].split_once(&line[..1]).map(|v| v.0),
            _ => line.split_ascii_whitespace().next(),
        };
        let Some(target) = token.filter(|s| !s.contains(['$', '`'])) else {
            continue;
        };
        if !Path::new(target).is_absolute()
            && (!target.starts_with("electron") || target.contains('/'))
        {
            continue;
        }
        let Some(p) = resolve(OsStr::new(target), env::var_os("PATH")) else {
            continue;
        };
        if p != file && executable(&p) {
            if bundle(&p) {
                return Some(Launch::Electron);
            }
            if let Some(kind) = layout(&p).or_else(|| wrapper(&p, depth - 1)) {
                return Some(kind);
            }
        }
    }
    None
}

fn layout(file: &Path) -> Option<Launch> {
    let dir = file.parent()?;
    if matches!(dir.to_str(), Some("/usr/bin" | "/usr/local/bin")) {
        return distribution(&dir.parent()?.join("lib").join(file.file_name()?));
    }
    // Some packages put the CLI in an internal bin/ next to resources/.
    distribution(dir).or_else(|| {
        if dir.file_name()? == "bin" {
            distribution(dir.parent()?)
        } else {
            None
        }
    })
}

fn bundle(file: &Path) -> bool {
    file.extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("appimage"))
}

fn detect(file: &Path) -> Launch {
    if matches!(
        file.file_name().and_then(OsStr::to_str),
        Some("chrome-sandbox" | "chrome_crashpad_handler" | "chrome-sandbox-helper")
    ) {
        return Launch::Plain;
    }
    if bundle(file) {
        // A self-mounting bundle hides its resources until exec.
        return Launch::Electron;
    }
    layout(file)
        .or_else(|| wrapper(file, 2))
        .unwrap_or(Launch::Plain)
}

fn program(mut args: &[OsString]) -> Option<&OsStr> {
    let first = args.first()?;
    if Path::new(first).file_name()? != "env" {
        return Some(first);
    }
    args = &args[1..];
    while let Some((arg, rest)) = args.split_first() {
        if arg == "--" {
            return rest.first().map(OsString::as_os_str);
        }
        if arg.as_encoded_bytes().starts_with(b"-") {
            return None;
        }
        if let Some((key, _)) = arg.to_str().and_then(|s| s.split_once('=')) {
            if matches!(
                key,
                "SNAP"
                    | "SNAP_NAME"
                    | "FLATPAK_ID"
                    | "FLATPAK_SANDBOX_DIR"
                    | "ELECTRON_RUN_AS_NODE"
            ) {
                return None;
            }
            args = rest;
        } else {
            return Some(arg);
        }
    }
    None
}

impl Launch {
    pub(super) fn for_args(args: &[OsString]) -> io::Result<Self> {
        let Some(exe) = program(args) else {
            return Ok(Self::Plain);
        };
        let name = Path::new(exe).file_name().and_then(OsStr::to_str);
        if matches!(
            name,
            Some(
                "steam"
                    | "steam.sh"
                    | "steam-runtime"
                    | "steam-native"
                    | "flatpak"
                    | "snap"
                    | "viavpn"
                    | "--check"
            )
        ) || ["FLATPAK_ID", "SNAP", "SNAP_NAME", "ELECTRON_RUN_AS_NODE"]
            .iter()
            .any(|s| env::var_os(s).is_some())
            || Path::new("/.flatpak-info").exists()
        {
            return Ok(Self::Plain);
        }
        let mode = env::var_os("NOVPN_ELECTRON_SCOPE");
        if mode.as_deref() == Some(OsStr::new("0")) {
            return Ok(Self::Plain);
        }
        if let Some(id) = env::var_os("NOVPN_CHROMIUM_APP_ID") {
            let name = id.to_str().filter(|s| valid_id(s)).ok_or_else(|| {
                io::Error::other("Некорректный идентификатор приложения Chromium.")
            })?;
            return Ok(Self::Browser(name.to_owned()));
        }
        let detected = resolve(exe, env::var_os("PATH")).map_or(Self::Plain, |p| detect(&p));
        // A forced legacy hint must not turn off PID-based browser protection.
        if detected == Self::Plain && mode.as_deref() == Some(OsStr::new("1")) {
            return Ok(Self::Electron);
        }
        Ok(detected)
    }

    pub(super) fn configure(&self, cmd: &mut Command) {
        if *self != Self::Plain && env::var_os(HINT).is_none() {
            cmd.env(HINT, "").env(OWNER, "1");
        }
        // An explicit choice of application ID applies to just this exec.
        cmd.env_remove("NOVPN_CHROMIUM_APP_ID");
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn exact_scope_names() {
        for name in [
            "org.chromium.Chromium",
            "com.google.Chrome.beta",
            "org.example.App2",
            "pinokio",
        ] {
            let value = unit(name);
            assert_eq!(
                unit_pid(value.strip_prefix("--unit=").unwrap()),
                Some(std::process::id())
            );
        }
        for bad in [
            "app-../a-1.scope",
            "app--1.scope",
            "app-foo..bar-9.scope",
            "app-.a-2.scope",
            "app-foo.-1.scope",
            "app-a.b-0.scope",
            "app-test-01.scope",
            "app-test-4294967296.scope",
            "app-steam-app123-1.scope",
            "app-x-1.scope/child",
            "app-a$-9.scope",
            "app-a-3.service",
            "app-a-4.scope\n",
        ] {
            assert_eq!(unit_pid(bad), None, "{bad:?}");
        }
        assert!(!valid_id(&"X".repeat(161)));
    }

    #[test]
    fn env_prefix_is_inspected_without_changing_argv() {
        let args = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        let input = args(&[
            "/usr/bin/env",
            "A=x y",
            "B=$HOME",
            "--",
            "/opt/A B/app",
            "--arg",
            "",
        ]);
        assert_eq!(program(&input), Some(OsStr::new("/opt/A B/app")));
        assert_eq!(input[2], "B=$HOME");
        for items in [
            &["env", "-i", "test"],
            &["env", "ELECTRON_RUN_AS_NODE=1", "test"],
            &["env", "FLATPAK_ID=x", "test"],
        ] {
            assert!(program(&args(items)).is_none());
        }
        for skip in [
            "steam",
            "steam-runtime",
            "flatpak",
            "snap",
            "viavpn",
            "--check",
        ] {
            assert_eq!(Launch::for_args(&args(&[skip])).unwrap(), Launch::Plain);
        }
    }

    #[test]
    fn packaged_runtimes_and_wrappers() {
        let tmp = env::temp_dir().join(format!("novpn-chromium-test-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        let dir = tmp.join("Unknown App");
        fs::create_dir_all(dir.join("resources/app")).unwrap();
        let exe = dir.join("unknown");
        let alias = tmp.join("link");
        let sh = tmp.join("start");
        fs::write(&exe, b"").unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&exe, &alias).unwrap();
        assert_eq!(
            resolve(OsStr::new("link"), Some(tmp.clone().into_os_string())).unwrap(),
            exe
        );
        assert_eq!(resolve(alias.as_os_str(), None).unwrap(), exe);
        assert_eq!(detect(&exe), Launch::Plain);
        for f in ["icudtl.dat", "chrome_100_percent.pak"] {
            fs::write(dir.join(f), b"").unwrap();
        }
        assert_eq!(detect(&exe), Launch::Plain);
        fs::write(
            &sh,
            format!("#!/bin/sh\nexec \"{}\" \"$@\"\n", exe.display()),
        )
        .unwrap();
        for marker in ["app.asar", "default_app.asar", "app/package.json"] {
            let path = dir.join("resources").join(marker);
            fs::write(&path, b"").unwrap();
            assert_eq!(detect(&exe), Launch::Electron);
            assert_eq!(detect(&sh), Launch::Electron);
            assert_eq!(detect(&dir.join("bin/launcher")), Launch::Electron);
            assert_eq!(detect(&dir.join("chrome-sandbox")), Launch::Plain);
            fs::remove_file(path).unwrap();
        }
        assert_eq!(detect(Path::new("Example.AppImage")), Launch::Electron);
        fs::write(dir.join("resources.pak"), b"").unwrap();
        symlink(&exe, dir.join("chromium")).unwrap();
        assert_eq!(detect(&sh), Launch::Browser(CHROMIUM.into()));
        let second = tmp.join("start2");
        fs::set_permissions(&sh, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            &second,
            format!("#!/bin/sh\nexec '{}' \"$@\"\n", sh.display()),
        )
        .unwrap();
        assert_eq!(detect(&second), Launch::Browser(CHROMIUM.into()));
        fs::write(dir.join("google-chrome"), b"").unwrap();
        assert_eq!(detect(&exe), Launch::Browser(CHROME.into()));
        fs::write(dir.join("CHROME_VERSION_EXTRA"), "beta\n").unwrap();
        assert_eq!(
            detect(&exe),
            Launch::Browser("com.google.Chrome.beta".into())
        );
        fs::write(
            &sh,
            format!(
                "#!/bin/sh\nexec $(touch {}/must-not-exist)\n",
                tmp.display()
            ),
        )
        .unwrap();
        assert_eq!(detect(&sh), Launch::Plain);
        assert!(!tmp.join("must-not-exist").exists());
        fs::write(
            &sh,
            format!(
                "#!/bin/sh\nexec \"{}\"\n{}",
                exe.display(),
                " ".repeat(8192)
            ),
        )
        .unwrap();
        assert_eq!(detect(&sh), Launch::Plain);
        fs::remove_dir_all(&tmp).unwrap();
    }
}
