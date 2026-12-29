use crate::{
    assignments::{id, iface, parse},
    json::{quote, Document},
};
use std::{
    collections::BTreeSet,
    ffi::{c_void, CStr, CString},
    fmt, fs, io,
    net::IpAddr,
};

pub const CONF: &str = "/etc/novpn.conf";
pub const RUN: &str = "/run/novpn";
pub const UPLINK: &str = "/run/novpn/iface";
pub const POLICY: &str = "/run/novpn/policy.json";
pub const DNS: &str = "/etc/novpn-dns.conf";

pub fn session(uid: u32) -> String {
    format!("user.slice/user-{uid}.slice/user@{uid}.service")
}

pub fn physical(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    iface(name)
        && lower != "lo"
        && ![
            "amn",
            "tun",
            "tap",
            "wg",
            "awg",
            "tailscale",
            "docker",
            "veth",
            "virbr",
            "br-",
            "zt",
            "vpn",
            "ppp",
            "ipsec",
        ]
        .iter()
        .any(|p| lower.starts_with(p))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Prefix {
    pub ip: IpAddr,
    pub len: u8,
}

impl Prefix {
    pub fn parse(raw: &str) -> io::Result<Self> {
        let (host, bits) = raw
            .split_once('/')
            .map_or((raw, None), |(a, b)| (a, Some(b)));
        let err = || io::Error::other(format!("Некорректная сеть исключения {raw}"));
        let ip: IpAddr = host.parse().map_err(|_| err())?;
        let width = if ip.is_ipv4() { 32 } else { 128 };
        let len = match bits {
            Some(v) if v.bytes().all(|c| c.is_ascii_digit()) => {
                v.parse::<u8>().map_err(|_| err())?
            }
            None => width,
            _ => return Err(err()),
        };
        if len == 0 || len > width || Self::integer(ip) & ((1u128 << (width - len)) - 1) != 0 {
            return Err(err());
        }
        Ok(Self { ip, len })
    }
    pub fn integer(ip: IpAddr) -> u128 {
        match ip {
            IpAddr::V4(a) => u32::from(a) as u128,
            IpAddr::V6(a) => u128::from(a),
        }
    }
    pub fn interval(&self) -> (bool, u128, u128) {
        let start = Self::integer(self.ip);
        let width = if self.ip.is_ipv4() { 32 } else { 128 };
        (
            self.ip.is_ipv4(),
            start,
            start | ((1u128 << (width - self.len)) - 1),
        )
    }
}
impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.ip, self.len)
    }
}

#[link(name = "idn2")]
unsafe extern "C" {
    fn idn2_lookup_u8(src: *const u8, dest: *mut *mut u8, flags: i32) -> i32;
    fn idn2_free(ptr: *mut c_void);
}
fn ascii_domain(s: &str) -> io::Result<String> {
    if s.is_ascii() {
        return Ok(s.to_ascii_lowercase());
    }
    let raw = CString::new(s)?;
    let mut addr = std::ptr::null_mut();
    // SAFETY: NUL-terminated input. libidn2 returns an allocated ASCII domain.
    // Transitional mapping preserves the previous IDNA encoding for old settings.
    unsafe {
        if idn2_lookup_u8(raw.as_ptr().cast(), &mut addr, 4 | 32) != 0 || addr.is_null() {
            return Err(io::Error::other("Некорректный домен"));
        }
        let name = CStr::from_ptr(addr.cast()).to_string_lossy().into_owned();
        idn2_free(addr.cast());
        Ok(name)
    }
}
pub fn domains(raw: &str) -> io::Result<Vec<String>> {
    let mut result = Vec::new();
    for token in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        let name = ascii_domain(token.trim_end_matches('.'))?;
        if name.len() > 253
            || !name.contains('.')
            || name
                .rsplit('.')
                .next()
                .unwrap()
                .bytes()
                .all(|b| b.is_ascii_digit())
            || name.split('.').any(|p| {
                p.is_empty()
                    || p.len() > 63
                    || p.starts_with('-')
                    || p.ends_with('-')
                    || !p
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            })
        {
            return Err(io::Error::other(
                "Укажите полные домены без URL, порта и звёздочек.",
            ));
        }
        if !result.contains(&name) {
            result.push(name)
        }
        if result.len() > 32 {
            return Err(io::Error::other("Можно указать до 32 доменов."));
        }
    }
    Ok(result)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub mark: u32,
    pub priority: u32,
    pub table: u32,
}
impl Policy {
    fn from_values(raw: &str, prio: &str, table: &str) -> io::Result<Self> {
        let mark = if let Some(h) = raw.strip_prefix("0x") {
            if h.bytes().all(|c| c.is_ascii_hexdigit()) {
                u32::from_str_radix(h, 16).ok()
            } else {
                None
            }
        } else {
            id(raw)
        };
        Ok(Self {
            mark: mark
                .filter(|&n| n > 0)
                .ok_or_else(|| io::Error::other("Проверьте NOVPN_MARK."))?,
            priority: id(prio)
                .filter(|n| (2..32764).contains(n))
                .ok_or_else(|| io::Error::other("Проверьте NOVPN_PRIO."))?,
            table: id(table)
                .filter(|n| (1..=251).contains(n))
                .ok_or_else(|| io::Error::other("Проверьте NOVPN_TABLE."))?,
        })
    }
    pub fn saved() -> io::Result<Option<Self>> {
        let text = crate::read(POLICY)?;
        if text.is_empty() {
            return Ok(None);
        }
        let doc = Document::parse(&text)?;
        let r = doc.root();
        let field = |name: &str| {
            r.get(name)
                .text()
                .ok_or_else(|| io::Error::other("Повреждён policy.json"))
        };
        Self::from_values(field("MARK")?, field("PRIO")?, field("TABLE")?).map(Some)
    }
}
pub struct Config {
    pub policy: Policy,
    pub mark_text: String,
    pub iface: String,
    pub auto: bool,
    pub dns_tls: bool,
    pub dns_policy: crate::dns_policy::DnsPolicy,
    pub happ_direct: String,
    pub bpf: bool,
    pub wait: u32,
    pub first: bool,
    pub games: bool,
    pub steam_via: String,
    pub names: Vec<String>,
    pub networks: BTreeSet<Prefix>,
}
impl Config {
    pub fn load() -> io::Result<Self> {
        Self::parse(&fs::read_to_string(CONF)?)
    }
    pub fn parse(text: &str) -> io::Result<Self> {
        let f = parse(text)?;
        let dns_policy = crate::dns_policy::DnsPolicy::parse(&f)?;
        let get = |name: &str| f.get(name).map(String::as_str);
        let flag = |name: &str| match get(name).unwrap_or("1") {
            "1" => Ok(true),
            "0" => Ok(false),
            _ => Err(io::Error::other(format!("Проверьте NOVPN_{name}."))),
        };
        let iface = get("IFACE").unwrap_or("");
        if iface == "happ-xray"
            || !physical(iface)
            || get("SLICE").unwrap_or("novpn.slice") != "novpn.slice"
        {
            return Err(io::Error::other("Проверьте NOVPN_IFACE и NOVPN_SLICE."));
        }
        let steam_via = get("STEAM_VIA_VPN").unwrap_or("");
        if steam_via.split_whitespace().any(|s| id(s).is_none()) {
            return Err(io::Error::other("Проверьте AppID Steam."));
        }
        let mark = get("MARK").unwrap_or("0x2024");
        let networks = get("VIA_VPN")
            .unwrap_or("")
            .split_whitespace()
            .map(Prefix::parse)
            .collect::<io::Result<_>>()?;
        Ok(Self {
            policy: Policy::from_values(
                mark,
                get("PRIO").unwrap_or("1000"),
                get("TABLE").unwrap_or("100"),
            )?,
            mark_text: mark.into(),
            iface: iface.into(),
            auto: flag("AUTO_IFACE")?,
            dns_tls: dns_policy.secure(),
            dns_policy,
            happ_direct: crate::happ_rules::normalize(get("HAPP_DIRECT_DNS").unwrap_or(""))?,
            bpf: flag("BPF")?,
            first: flag("STEAM_FIRST_SOCKET")?,
            games: flag("STEAM_GAMES")?,
            steam_via: steam_via.into(),
            names: domains(get("VIA_VPN_DOMAINS").unwrap_or(""))?,
            wait: id(get("WAIT").unwrap_or("60"))
                .filter(|v| *v <= 300)
                .ok_or_else(|| io::Error::other("Проверьте NOVPN_WAIT."))?,
            networks,
        })
    }
    pub fn policy_json(&self) -> String {
        format!(
            r#"{{"MARK":{},"PRIO":"{}","TABLE":"{}"}}"#,
            quote(&self.mark_text),
            self.policy.priority,
            self.policy.table
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_existing_settings() {
        let c = Config::parse(include_str!("../../../novpn.conf")).unwrap();
        assert!(!c.dns_tls);
        assert!(!Config::parse("NOVPN_IFACE=eth0").unwrap().dns_tls);
        assert!(
            Config::parse("NOVPN_IFACE=eth0\nNOVPN_DNS_TLS=1")
                .unwrap()
                .dns_tls
        );
        assert_eq!(c.policy.mark, 0x2024);
        assert!(c.networks.contains(&Prefix::parse("2.21.0.0/16").unwrap()));
        assert_eq!(
            domains("bücher.example,EXAMPLE.ORG. example.org").unwrap(),
            ["xn--bcher-kva.example", "example.org"]
        );
        for k in [
            "PRIO=32764",
            "TABLE=252",
            "MARK=0",
            "MARK=0x100000000",
            "WAIT=301",
            "VIA_VPN=0.0.0.0/0",
            "STEAM_VIA_VPN=+9",
            "BPF=2",
            "ADAPTER_DNS_TLS=2",
            "ADAPTER_DNS_TLS=1\nNOVPN_BPF=0",
            "DNS_TLS=2",
            "DNS_TLS=on",
            "DNS_TLS=1\nNOVPN_BPF=0",
        ] {
            assert!(
                Config::parse(&format!("NOVPN_IFACE=eth0\nNOVPN_{k}")).is_err(),
                "{k}"
            );
        }
    }
    #[test]
    fn filters_and_network_boundaries() {
        assert!(!physical("wg0") && !physical("tun0") && !physical("lo") && physical("enp1s0"));
        for bad in [
            "::/0",
            "0.0.0.0/0",
            "1.2.3.4/33",
            "::/129",
            "10.1.1.1/8",
            "bad",
        ] {
            assert!(Prefix::parse(bad).is_err())
        }
        assert_eq!(
            Prefix::parse("127.0.0.1").unwrap().to_string(),
            "127.0.0.1/32"
        );
        assert_eq!(Prefix::parse("::1").unwrap().len, 128);
    }
}
