//! Root-only discovery for opt-in split DNS. Never inspect a VPN profile,
//! arguments, environment, keys, or network payload. Only a matching live
//! /dev/net/tun FD and executable in our netns qualify a userspace client.
use crate::{
    dns_tunnels::{self, Client, Device, Driver, Entry, Name},
    invalid,
    rtnl::Netlink,
    support,
};
use std::{collections::BTreeMap, fs, io, os::unix::fs::MetadataExt, path::Path};

fn program(base: &str) -> Option<Client> {
    match base
        .trim_end_matches(" (deleted)")
        .to_ascii_lowercase()
        .as_str()
    {
        "sing-box" | "singbox" => Some(Client::Sing),
        "amneziawg-go" | "awg-go" => Some(Client::AwgGo),
        "tailscaled" | "openvpn" | "openconnect" | "zerotier-one" | "wireguard-go" => {
            Some(Client::Other)
        }
        _ => None,
    }
}
fn record(owners: &mut BTreeMap<Name, Client>, name: Name, client: Client) {
    owners
        .entry(name)
        .and_modify(|previous| {
            if *previous != client {
                *previous = Client::Unknown
            }
        })
        .or_insert(client);
}
fn owners() -> io::Result<BTreeMap<Name, Client>> {
    let mut found = BTreeMap::new();
    let ours = fs::read_link("/proc/self/ns/net")?;
    for p in fs::read_dir("/proc")? {
        let p = p?;
        if !p
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let dir = p.path();
        let executable = dir.join("exe");
        let Ok(path) = fs::read_link(&executable) else {
            continue;
        };
        let Some(client) = path.file_name().and_then(|n| n.to_str()).and_then(program) else {
            continue;
        };
        if fs::read_link(dir.join("ns/net")).ok().as_ref() != Some(&ours) {
            continue;
        }
        let Ok(meta) = fs::metadata(&executable) else {
            continue;
        };
        // An arbitrary executable renamed to sing-box is not sufficient.
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            continue;
        }
        let Ok(fds) = fs::read_dir(dir.join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if fs::read_link(fd.path()).as_deref().ok() != Some(Path::new("/dev/net/tun")) {
                continue;
            }
            let info = dir.join("fdinfo").join(fd.file_name());
            let Ok(info) = fs::read_to_string(info) else {
                continue;
            };
            let Some(name) = info.lines().find_map(|s| s.strip_prefix("iff:")) else {
                continue;
            };
            let Ok(name) = Name::parse(name.trim()) else {
                continue;
            };
            if fs::read_link(&executable).ok().as_ref() == Some(&path)
                && fs::read_link(dir.join("ns/net")).ok().as_ref() == Some(&ours)
                && fs::read_link(fd.path()).as_deref().ok() == Some(Path::new("/dev/net/tun"))
            {
                record(&mut found, name, client);
            }
        }
    }
    Ok(found)
}
fn classify(d: Device, owner: Option<Client>) -> Client {
    if d.name.text() == dns_tunnels::HAPP {
        return if d.driver == Driver::Tun {
            Client::Happ
        } else {
            Client::Unknown
        };
    }
    match d.driver {
        Driver::KernelAwg => Client::AwgKernel,
        Driver::Tun => match owner {
            Some(Client::Sing) => Client::Sing,
            Some(Client::AwgGo) => Client::AwgGo,
            Some(Client::Other) if !d.reserved() => Client::Other,
            _ => Client::Unknown,
        },
        Driver::Unsupported if !d.reserved() => Client::Other,
        _ => Client::Unknown,
    }
}
pub fn inspect(nl: &mut Netlink) -> io::Result<Vec<Entry>> {
    let live = dns_tunnels::snapshot(nl)?;
    let mut source = BTreeMap::new();
    if live
        .iter()
        .any(|d| d.up && d.driver == Driver::Tun && d.name.text() != dns_tunnels::HAPP)
    {
        source = owners()?;
        // Never publish an owner found while the link was being replaced.
        if live != dns_tunnels::snapshot(nl)? {
            return Err(invalid());
        }
    }
    Ok(live
        .into_iter()
        // The dedicated legacy path is already fenced and verified by
        // live link type. Avoid a second invalidation on debounced sync.
        .filter(|d| d.name.text() != dns_tunnels::HAPP)
        .map(|d| Entry {
            device: d,
            client: classify(d, source.get(&d.name).copied()),
        })
        .collect())
}
pub fn publish(entries: Option<&[Entry]>) -> io::Result<()> {
    // An inventory error must not look like a verified empty inventory.
    // Keep direct encryption and independent firewall fences available.
    let text = entries
        .map(dns_tunnels::encode)
        .unwrap_or_else(|| "novpn-dns-tunnels-unavailable\n".to_owned());
    let path = dns_tunnels::PATH;
    if fs::symlink_metadata(path).is_ok_and(|s| {
        s.is_file() && s.uid() == 0 && s.mode() & 0o7777 == 0o644 && s.len() == text.len() as u64
    }) && fs::read_to_string(path).is_ok_and(|old| old == text)
    {
        return Ok(());
    }
    support::atomic(path, &text, 0o644)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_matching_client_can_own_a_tun() {
        let mut d = Device {
            index: 77,
            name: Name::parse("custom_7").unwrap(),
            driver: Driver::Tun,
            up: true,
        };
        assert_eq!(classify(d, program("sing-box")), Client::Sing);
        assert_eq!(classify(d, program("amneziawg-go")), Client::AwgGo);
        assert_eq!(classify(d, program("wireguard-go")), Client::Other);
        assert_eq!(classify(d, program("fake-sing-box")), Client::Unknown);
        d.name = Name::parse("awg0").unwrap();
        assert_eq!(classify(d, None), Client::Unknown);
        d.driver = Driver::KernelAwg;
        assert_eq!(classify(d, None), Client::AwgKernel);
        d.driver = Driver::Unsupported;
        assert_eq!(classify(d, program("amneziawg-go")), Client::Unknown);
        let mut owners = BTreeMap::new();
        record(&mut owners, d.name, Client::AwgGo);
        record(&mut owners, d.name, Client::Sing);
        assert_eq!(owners[&d.name], Client::Unknown);
    }
}
