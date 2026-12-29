//! Split DNS only. A link name or a route alone never authenticates a VPN
//! client. The root network reconciler identifies the owner, the unprivileged
//! TLS worker independently compares that identity with live kernel links.
use crate::{
    assignments, invalid,
    rtnl::{Attrs, Netlink},
};
use std::{collections::BTreeSet, fs, io, os::unix::fs::MetadataExt};
pub const PATH: &str = "/run/novpn/dns-tunnels";
pub const HAPP: &str = "happ-xray";
const HEADER: &str = "novpn-dns-tunnels-v1";
const MAX: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Ord, PartialOrd)]
pub struct Name([u8; 16]);
impl Name {
    pub fn parse(name: &str) -> io::Result<Self> {
        if !assignments::iface(name) || name == "lo" {
            return Err(invalid());
        }
        let mut bytes = [0; 16];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(Self(bytes))
    }
    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap().trim_end_matches('\0')
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Ord, PartialOrd)]
pub enum Driver {
    Tun,
    KernelAwg,
    Unsupported,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Ord, PartialOrd)]
pub struct Device {
    pub index: u32,
    pub name: Name,
    pub driver: Driver,
    pub up: bool,
}
impl Device {
    pub fn reserved(self) -> bool {
        let name = self.name.text().to_ascii_lowercase();
        name == HAPP
            || ["sing-box", "singbox", "sbtun", "awg", "amn"]
                .iter()
                .any(|p| name.starts_with(p))
    }
}
pub fn snapshot(nl: &mut Netlink) -> io::Result<Vec<Device>> {
    let mut list = Vec::new();
    nl.dump(18, 0, |m| {
        if m.len() < 16 {
            return Err(invalid());
        }
        let a = Attrs::parse(&m[16..])?;
        let name = a.text(3).ok_or_else(invalid)?;
        let kind = a
            .get(18)
            .map(Attrs::parse)
            .transpose()?
            .and_then(|i| i.text(1));
        if name != HAPP && !matches!(kind, Some("tun" | "amneziawg")) {
            return Ok(());
        }
        let name = Name::parse(name)?;
        let index = u32::from_ne_bytes(m[4..8].try_into().unwrap());
        if index == 0 || list.len() >= MAX {
            return Err(invalid());
        }
        let up = u32::from_ne_bytes(m[8..12].try_into().unwrap()) & 1 != 0;
        let driver = match kind {
            Some("tun") => {
                let path = format!("/sys/class/net/{}/tun_flags", name.text());
                let flags = fs::read_to_string(path)?;
                let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
                    .map_err(|_| invalid())?;
                if flags & 3 == 1 {
                    Driver::Tun
                } else {
                    Driver::Unsupported
                }
            }
            Some("amneziawg") => Driver::KernelAwg,
            _ => Driver::Unsupported,
        };
        list.push(Device {
            index,
            name,
            driver,
            up,
        });
        Ok(())
    })?;
    list.sort_unstable();
    Ok(list)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Client {
    Happ,
    Sing,
    AwgGo,
    AwgKernel,
    Unknown,
    Other,
}
impl Client {
    pub fn trusted(self) -> bool {
        matches!(
            self,
            Self::Happ | Self::Sing | Self::AwgGo | Self::AwgKernel
        )
    }
    pub fn tag(self) -> &'static str {
        match self {
            Self::Happ => "happ",
            Self::Sing => "sing-box",
            Self::AwgGo => "awg-go",
            Self::AwgKernel => "amneziawg",
            Self::Unknown => "unknown",
            Self::Other => "other",
        }
    }
    fn matches(self, dev: Device) -> bool {
        match self {
            Self::Happ => dev.name.text() == HAPP && dev.driver == Driver::Tun,
            Self::Sing | Self::AwgGo => dev.driver == Driver::Tun && dev.name.text() != HAPP,
            Self::AwgKernel => dev.driver == Driver::KernelAwg,
            Self::Unknown => true,
            Self::Other => !dev.reserved() && dev.driver != Driver::KernelAwg,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    pub device: Device,
    pub client: Client,
}
pub fn encode(list: &[Entry]) -> String {
    let mut text = format!("{HEADER}\n");
    for e in list {
        let d = e.device;
        let driver = match d.driver {
            Driver::Tun => "tun",
            Driver::KernelAwg => "amneziawg",
            Driver::Unsupported => "invalid",
        };
        text.push_str(&format!(
            "{} {} {} {} {}\n",
            d.index,
            d.name.text(),
            driver,
            u8::from(d.up),
            e.client.tag()
        ));
    }
    text
}
fn decode(text: &str) -> io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    let mut names = BTreeSet::new();
    let mut indices = BTreeSet::new();
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err(invalid());
    }
    for line in lines {
        let f = line.split_ascii_whitespace().collect::<Vec<_>>();
        let [index, name, kind, up, tag] = f.as_slice() else {
            return Err(invalid());
        };
        let index = index.parse::<u32>().map_err(|_| invalid())?;
        let name = Name::parse(name)?;
        if out.len() >= MAX || index == 0 || !names.insert(name) || !indices.insert(index) {
            return Err(invalid());
        }
        let driver = match *kind {
            "tun" => Driver::Tun,
            "amneziawg" => Driver::KernelAwg,
            "invalid" => Driver::Unsupported,
            _ => return Err(invalid()),
        };
        let up = match *up {
            "1" => true,
            "0" => false,
            _ => return Err(invalid()),
        };
        let device = Device {
            index,
            name,
            driver,
            up,
        };
        let client = [
            Client::Happ,
            Client::Sing,
            Client::AwgGo,
            Client::AwgKernel,
            Client::Unknown,
            Client::Other,
        ]
        .into_iter()
        .find(|c| c.tag() == *tag && c.matches(device))
        .ok_or_else(invalid)?;
        out.push(Entry { device, client });
    }
    if encode(&out) != text {
        return Err(invalid());
    }
    Ok(out)
}
pub fn load() -> io::Result<Vec<Entry>> {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};
    // O_NOFOLLOW | O_NONBLOCK. A replaced registry must not redirect
    // the reader or block a DNS worker on a named pipe.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(PATH)?;
    let st = file.metadata()?;
    if !st.is_file() || st.uid() != 0 || st.mode() & 0o7777 != 0o644 || st.len() > 16384 {
        return Err(invalid());
    }
    let mut text = String::new();
    file.take(16385).read_to_string(&mut text)?;
    decode(&text)
}

/// A new unclassified TUN is not an offline signal. The normal direct
/// fallback applies only after the last candidate is down or gone.
pub fn choose(live: &[Device], known: &[Entry]) -> io::Result<Option<Device>> {
    let mut selected = None;
    for &d in live.iter().filter(|d| d.up) {
        let client = if d.name.text() == HAPP && d.driver == Driver::Tun {
            Client::Happ // legacy dedicated device, checked by type and witness
        } else if d.driver == Driver::KernelAwg {
            Client::AwgKernel
        } else {
            known
                .iter()
                .find(|e| e.device == d)
                .map(|e| e.client)
                .ok_or_else(invalid)?
        };
        if !client.matches(d) {
            return Err(invalid());
        }
        if client == Client::Other {
            continue;
        }
        if !client.trusted() || selected.replace(d).is_some() {
            return Err(invalid());
        }
    }
    Ok(selected)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn dev(index: u32, name: &str, driver: Driver) -> Device {
        Device {
            index,
            name: Name::parse(name).unwrap(),
            driver,
            up: true,
        }
    }
    #[test]
    fn exact_identity_and_mutual_exclusion() {
        let a = dev(5, "client0", Driver::Tun);
        let b = dev(6, "awg0", Driver::KernelAwg);
        let s = Entry {
            device: a,
            client: Client::Sing,
        };
        let g = Entry {
            device: b,
            client: Client::AwgKernel,
        };
        assert_eq!(decode(&encode(&[s, g])).unwrap(), [s, g]);
        assert_eq!(choose(&[a], &[s]).unwrap(), Some(a));
        assert_eq!(choose(&[b], &[g]).unwrap(), Some(b));
        assert!(choose(&[a, b], &[s, g]).is_err());
        assert!(choose(&[Device { index: 9, ..a }], &[s]).is_err());
        assert!(choose(
            &[Device {
                driver: Driver::Unsupported,
                ..a
            }],
            &[s]
        )
        .is_err());
        assert_eq!(choose(&[Device { up: false, ..a }], &[s]).unwrap(), None);
        assert!(choose(&[a], &[]).is_err());
        assert!(choose(
            &[a],
            &[Entry {
                device: a,
                client: Client::Unknown
            }]
        )
        .is_err());
        assert_eq!(
            choose(
                &[a],
                &[Entry {
                    device: a,
                    client: Client::Other
                }]
            )
            .unwrap(),
            None
        );
    }
    #[test]
    fn unsupported_or_stale_ownership_cannot_open_an_ordinary_path() {
        let s = dev(5, "client0", Driver::Tun);
        let awg = dev(7, "custom", Driver::KernelAwg);
        let happ = dev(9, HAPP, Driver::Tun);
        let c = Entry {
            device: s,
            client: Client::AwgGo,
        };
        assert_eq!(choose(&[s], &[c]).unwrap(), Some(s));
        assert!(choose(&[s, happ], &[c]).is_err());
        assert!(choose(&[s, awg], &[c]).is_err());
        assert!(choose(
            &[Device {
                name: Name::parse("client1").unwrap(),
                ..s
            }],
            &[c]
        )
        .is_err());
        assert!(choose(
            &[s],
            &[Entry {
                device: Device { up: false, ..s },
                ..c
            }]
        )
        .is_err());
        assert!(decode("novpn-dns-tunnels-unavailable\n").is_err());
        assert_eq!(choose(&[], &decode(&encode(&[])).unwrap()).unwrap(), None);
        assert_eq!(choose(&[happ], &[]).unwrap(), Some(happ));
    }
    #[test]
    fn no_name_only_or_malformed_authority() {
        for value in [
            "1 awg0 invalid 1 awg-go",
            "1 awg0 tun 1 other",
            "1 s0 tun 1 amneziawg",
            "1 s0 amneziawg 1 sing-box",
            "0 s0 tun 1 sing-box",
            "1 ../bad tun 1 sing-box",
            "1 s0 tun 1 sing-box\n1 s1 tun 1 sing-box",
            "1 s0 tun 2 sing-box",
            "2 s0 tun 1 bad",
        ] {
            assert!(decode(&format!("{HEADER}\n{value}\n")).is_err(), "{value}");
        }
        assert!(choose(&[dev(7, HAPP, Driver::Unsupported)], &[]).is_err());
    }
}
