//! A fixed number of public targets. A custom check only accepts a public
//! domain on HTTPS 443. A URL, port, path, credentials or LAN name is invalid.
use crate::report::Check;
use std::{
    env, fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

#[derive(Debug)]
pub enum Profile {
    Steam,
    Battle,
    Rockstar,
    Models,
    Host(String, bool),
}

pub struct Service {
    pub compare_get: bool,
    pub check: Check,
    pub targets: Vec<(String, u16)>,
}
fn domain(s: &str) -> bool {
    s.is_ascii()
        && s.len() <= 253
        && s.contains('.')
        && ![
            ".local",
            ".home",
            ".localhost",
            ".internal",
            ".arpa",
            ".lan",
            ".test",
            ".invalid",
            ".onion",
            ".localdomain",
            ".ts.net",
        ]
        .iter()
        .any(|tail| s.ends_with(tail))
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && s.rsplit('.')
            .next()
            .is_some_and(|l| l.len() >= 2 && l.bytes().any(|c| c.is_ascii_alphabetic()))
}
impl Profile {
    pub fn parse(args: &[String]) -> Option<Self> {
        match args {
            [k] => match k.as_str() {
                "steam" => Some(Self::Steam),
                "battle" => Some(Self::Battle),
                "rockstar" => Some(Self::Rockstar),
                "models" => Some(Self::Models),
                _ => None,
            },
            [k, host, rest @ ..] if k == "host" && domain(&host.to_ascii_lowercase()) => {
                let compare = match rest {
                    [] => false,
                    [flag] if flag == "--compare-get" => true,
                    _ => return None,
                };
                Some(Self::Host(host.to_ascii_lowercase(), compare))
            }
            _ => None,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Self::Steam => "steam",
            Self::Battle => "battle",
            Self::Rockstar => "rockstar",
            Self::Models => "models",
            Self::Host(..) => "host",
        }
    }
    pub fn control(&self) -> &str {
        match self {
            Self::Steam => "store.steampowered.com",
            Self::Battle => "account.battle.net",
            Self::Rockstar => "socialclub.rockstargames.com",
            Self::Models => "huggingface.co",
            Self::Host(s, _) => s,
        }
    }
    pub fn services(&self) -> Vec<Service> {
        use Check::*;
        let https = |kind| Service {
            compare_get: matches!(self, Self::Host(_, true)),
            check: kind,
            targets: vec![(self.control().to_string(), 443)],
        };
        match self {
            Self::Steam => vec![
                Service {
                    check: Online,
                    compare_get: false,
                    targets: points(&recent("connection_log.txt"), true),
                },
                https(Store),
                Service {
                    check: Content,
                    compare_get: false,
                    targets: points(&recent("content_log.txt"), false),
                },
            ],
            Self::Battle | Self::Rockstar => vec![https(Account)],
            Self::Models | Self::Host(..) => vec![https(Site)],
        }
    }
}
// Read only the tail, without following a log file symlink or waiting on a pipe.
// No log line or account identifier is returned or stored.
fn recent(name: &str) -> String {
    let read = || {
        let path = Path::new(&env::var_os("HOME")?)
            .join(".local/share/Steam/logs")
            .join(name);
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        let meta = f.metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let size = 256 * 1024;
        f.seek(SeekFrom::Start(meta.len().saturating_sub(size)))
            .ok()?;
        let mut data = Vec::new();
        f.take(size).read_to_end(&mut data).ok()?;
        Some(String::from_utf8_lossy(&data).into_owned())
    };
    read().unwrap_or_default()
}
fn node(line: &str, cm: bool) -> Option<(&str, u16, &str)> {
    let (host, port) = if cm {
        let (_, point) = line
            .split_once("Connect() starting connection (")?
            .1
            .split_once(", ")?;
        let (host, raw) = point.strip_suffix(", WebSocket)")?.split_once(':')?;
        let port = raw.parse::<u16>().ok()?;
        if !matches!(port, 443 | 27017..=27025) || raw != port.to_string() {
            return None;
        }
        (host, port)
    } else {
        let (_, point) = line
            .split_once("stats: (SteamCache, ")?
            .1
            .split_once(") ")?;
        let (host, rest) = point.split_once(": ")?;
        if rest.split_once(" Bytes")?.0.parse::<u64>().ok()? == 0 {
            return None;
        }
        (host, 443)
    };
    let stem = if cm {
        host.strip_prefix("cmp")?.strip_suffix(".steamserver.net")?
    } else {
        host.strip_prefix("cache")?
            .strip_suffix(".steamcontent.com")?
    };
    let (idx, region) = stem.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 4 && s.bytes().all(|c| c.is_ascii_digit());
    if !digits(idx)
        || !region.is_ascii()
        || region.len() < 4
        || !region[..3].bytes().all(|b| b.is_ascii_lowercase())
        || !digits(&region[3..])
    {
        return None;
    }
    Some((host, port, region))
}
fn points(log: &str, cm: bool) -> Vec<(String, u16)> {
    let fallback = if cm {
        [
            ("cmp1-tyo3.steamserver.net", 27018, "tyo3"),
            ("cmp1-sto1.steamserver.net", 27019, "sto1"),
        ]
    } else {
        [
            ("cache5-fra1.steamcontent.com", 443, "fra1"),
            ("cache9-tyo3.steamcontent.com", 443, "tyo3"),
        ]
    };
    let mut out = Vec::new();
    let mut first = None;
    for (name, port, group) in log
        .lines()
        .rev()
        .filter_map(|s| node(s, cm))
        .chain(fallback)
    {
        if first == Some(group) {
            continue;
        }
        out.push((name.to_owned(), port));
        if out.len() == 2 {
            break;
        }
        first = Some(group);
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_arbitrary_urls() {
        for n in [
            "abc",
            "user@a.com",
            "a.com/",
            "foo.lan",
            "::1",
            "10.0.0.7",
            "127.1",
            "0x7f000001",
            "foo.local",
            "-a.com",
            "a..com",
            "https://a.com",
            "host.com:443",
            "a.com\n",
            "fe80::a%lo",
        ] {
            assert!(!domain(n), "{n}");
        }
        assert!(domain("store.steampowered.com"));
    }
    #[test]
    fn only_a_single_explicit_host_can_request_get() {
        let parse =
            |s: &str| Profile::parse(&s.split_whitespace().map(str::to_string).collect::<Vec<_>>());
        let approved = parse("host VK.ru --compare-get").unwrap();
        assert_eq!(approved.control(), "vk.ru");
        let s = approved.services();
        assert_eq!(s.len(), 1);
        assert!(s[0].compare_get);
        assert_eq!(s[0].targets, vec![("vk.ru".to_owned(), 443)]);
        for safe in ["host vk.ru", "models", "battle", "rockstar"] {
            assert!(parse(safe)
                .unwrap()
                .services()
                .iter()
                .all(|s| !s.compare_get));
        }
        for bad in [
            "host vk.ru --compare-get --compare-get",
            "host vk.ru --compare-get --expect-dot",
            "host example.com --expect-plain --compare-get",
            "host vk.ru --get",
            "steam --compare-get",
            "models --compare-get",
            "host --compare-get vk.ru",
            "host 127.0.0.1 --compare-get",
            "host vk.ru/x --compare-get",
            "host user@vk.ru --compare-get",
            "host https://vk.ru --compare-get",
            "host vk.ru:443 --compare-get",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }
    #[test]
    fn safe_pairs() {
        let log="stats: (SteamCache, 7) cache1-hkg1.steamcontent.com: 5 Bytes\nstats: (SteamCache, 2) cache2-hkg1.steamcontent.com: 9 Bytes\nstats: (SteamCache, 2) cache2-fi1.steamcontent.com.evil.org: 5 Bytes";
        let d = points(log, false);
        assert_eq!(d[0].0, "cache2-hkg1.steamcontent.com");
        assert_eq!(d.len(), 2);
        let x = "Connect() starting connection (a, cmp1-lax2.steamserver.net:27019, WebSocket)";
        assert_eq!(points(x, true)[0].1, 27019);
        for bad in [
            "localhost:443",
            "cmp1-lax2.steamserver.net:22",
            "cmp2-hkg1.steamserver.net.evil.org:443",
            "cmp1-юяx1.steamserver.net:443",
        ] {
            assert!(node(
                &format!("Connect() starting connection (a, {bad}, WebSocket)"),
                true
            )
            .is_none());
        }
    }
}
