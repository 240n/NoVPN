#![forbid(unsafe_code)]
/// The one real Steam unit. Synthetic routing checks run in separate transient
/// units and never export an AppID as a Steam launch.
pub const STEAM_UNIT: &str = "joyboy-000000000001";
pub const STEAM_HINTS: [&str; 4] = [
    "SteamAppId",
    "SteamGameId",
    "STEAM_COMPAT_APP_ID",
    "STEAM_COMPAT_DATA_PATH",
];

pub mod assignments;
pub mod launchers;
pub mod probe;
use assignments::{id, parse};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read, Result},
    path::Path,
};
pub fn check(ok: bool, msg: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(msg))
    }
}
pub fn var(key: &str) -> Result<String> {
    env::var(key).map_err(|_| io::Error::other(format!("Нет {key}")))
}
pub fn ns(kind: &str) -> Result<String> {
    Ok(fs::read_link(format!("/proc/self/ns/{kind}"))?
        .to_string_lossy()
        .into_owned())
}
pub fn group() -> Result<String> {
    fs::read_to_string("/proc/self/cgroup")?
        .trim()
        .strip_prefix("0::/")
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("Нужна cgroup v2"))
}
pub fn base(g: &str) -> Result<&str> {
    let b = g.strip_suffix("/client").unwrap_or("");
    let n = b
        .rsplit('/')
        .next()
        .and_then(|s| s.strip_prefix("joyboy-"))
        .and_then(|s| s.strip_suffix(".service"))
        .unwrap_or("");
    check(
        (6..=12).contains(&n.len())
            && n.bytes().all(|c| c.is_ascii_digit())
            && b.split('/').all(|s| {
                !matches!(s, "" | "." | "..")
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.@".contains(&c))
            }),
        "Для разделения Steam нужна отдельная группа",
    )?;
    Ok(b)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Auto,
    Direct,
    Vpn,
}
use Mode::*;
impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Auto => "auto",
            Direct => "direct",
            Vpn => "vpn",
        }
    }
    fn read(s: &str) -> Result<Self> {
        match s {
            "auto" => Ok(Auto),
            "vpn" => Ok(Vpn),
            "direct" => Ok(Direct),
            _ => Err(io::Error::other("Нужен режим auto, vpn или direct")),
        }
    }
}
pub fn consensus(ids: &[String]) -> Option<u32> {
    let mut result = None;
    for s in ids.iter().filter(|s| !matches!(s.as_str(), "" | "0")) {
        let n = id(s)?;
        if result.is_some_and(|v| v != n) {
            return None;
        }
        result = Some(n)
    }
    result
}
pub fn rules(raw: &str) -> Result<BTreeMap<u32, Mode>> {
    let mut map = BTreeMap::new();
    for pair in raw.split_whitespace() {
        let (key, v) = pair
            .split_once('=')
            .ok_or_else(|| io::Error::other("Формат AppID=режим"))?;
        let n = id(key).ok_or_else(|| io::Error::other("Неверный AppID"))?;
        check(map.insert(n, Mode::read(v)?).is_none(), "Повтор AppID")?;
    }
    Ok(map)
}
pub fn settings() -> Result<String> {
    let raw = fs::read_to_string("/etc/novpn.conf")?;
    let fields = parse(&raw)?;
    let games = fields.get("STEAM_GAMES").map_or("1", String::as_str);
    check(
        matches!(games, "0" | "1"),
        "Некорректное значение STEAM_GAMES",
    )?;
    let via = fields.get("STEAM_VIA_VPN").map_or("", String::as_str);
    check(
        via.split_whitespace().all(|s| id(s).is_some()),
        "Некорректный STEAM_VIA_VPN",
    )?;
    Ok(format!("{games} {via}"))
}
fn saved(home: &Path, app: u32) -> Result<Option<Mode>> {
    let p = home.join(".local/share/novpn/steam").join(app.to_string());
    match p.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        r => check(r?.is_file(), "Некорректный файл NoVPN")?,
    }
    let mut s = String::new();
    fs::File::open(p)?.take(16).read_to_string(&mut s)?;
    match s.as_str() {
        "direct\n" => Ok(Some(Direct)),
        "vpn\n" => Ok(Some(Vpn)),
        _ => Err(io::Error::other("Повреждено правило игры NoVPN")),
    }
}
pub fn decide(
    app: Option<u32>,
    explicit: Option<Mode>,
    opts: &str,
    global: &str,
    home: &Path,
) -> Result<(Mode, &'static str)> {
    let Some(n) = app else {
        return Ok((Vpn, "unknown-id"));
    };
    let (enable, ids) = global
        .split_once(' ')
        .ok_or_else(|| io::Error::other("Не загружены настройки"))?;
    check(
        matches!(enable, "1" | "0") && ids.split_whitespace().all(|s| id(s).is_some()),
        "Некорректные настройки",
    )?;
    let local = rules(opts)?.get(&n).copied();
    let file = saved(home, n)?;
    if explicit == Some(Vpn) {
        return Ok((Vpn, "viavpn"));
    }
    if file == Some(Vpn) || enable == "0" || ids.split_whitespace().any(|s| id(s) == Some(n)) {
        return Ok((Vpn, "novpn-vpn"));
    }
    if local == Some(Vpn) {
        return Ok((Vpn, "session"));
    }
    if let Some(m) = explicit {
        return Ok((m, "prefix"));
    }
    if let Some(m) = local {
        return Ok((m, "session"));
    }
    if let Some(m) = file {
        return Ok((m, "novpn"));
    }
    Ok((Auto, "default"))
}
/// Both addresses are contacted only from the isolated client's VPN route.
pub const RESOLVERS: [&str; 2] = ["1.1.1.1", "1.0.0.1"];
pub mod selection;

pub mod wire;
pub use wire::cache_host;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn groups() {
        assert!(base("app.slice/joyboy-123456.service/client").is_ok());
        for g in [
            "a/client",
            "../joyboy-123456.service/client",
            "joyboy-abcdef.service/client",
            "joyboy-123456.service/client/test",
        ] {
            assert!(base(g).is_err())
        }
    }
    #[test]
    fn ids() {
        for s in ["-3", "03", "0", "1 2", "4294967296", "", "22.1"] {
            assert_eq!(consensus(&[s.into()]), None)
        }
        assert_eq!(consensus(&["3".into(), "0".into(), "3".into()]), Some(3));
        assert_eq!(consensus(&["3".into(), "4".into()]), None)
    }
    #[test]
    fn options() {
        for s in ["3=direct 3=vpn", "03=vpn", "1=allow", "1=", "ab=direct"] {
            assert!(rules(s).is_err())
        }
    }
    #[test]
    fn modes() {
        let h = std::env::temp_dir().join(format!("joy-test-{}", std::process::id()));
        fs::create_dir(&h).unwrap();
        let f = h.join(".local/share/novpn/steam/570");
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        let m = |prefix, o, g| decide(Some(570), prefix, o, g, &h).unwrap().0;
        assert_eq!(m(None, "", "1 "), Auto);
        assert_eq!(m(None, "570=direct", "1 57"), Direct);
        assert_eq!(m(Some(Direct), "570=vpn", "1 "), Vpn);
        assert_eq!(m(Some(Vpn), "570=direct", "1 "), Vpn);
        assert_eq!(m(None, "570=direct", "1 570"), Vpn);
        assert_eq!(m(None, "", "0 "), Vpn);
        fs::write(&f, "direct\n").unwrap();
        assert_eq!(m(None, "", "1 "), Direct);
        assert_eq!(m(None, "570=auto", "1 "), Auto);
        fs::write(&f, "vpn\n").unwrap();
        assert_eq!(m(Some(Direct), "570=direct", "1 "), Vpn);
        fs::write(&f, "broken").unwrap();
        assert!(decide(Some(570), None, "", "1 ", &h).is_err());
        fs::remove_dir_all(h).unwrap();
    }
}
