//! All checks happen inside a real launcher scope, including the binding
//! and private resolver used by --torrent. Never emulate those with flags.
use crate::{
    assignments,
    report::{Failure, Mode},
};
use serde_json::Value;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{BufRead, BufReader, Read},
    net::Ipv4Addr,
    os::unix::net::UnixStream,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

fn uid() -> u32 {
    // SAFETY: Linux getuid has no arguments or failure return.
    unsafe { libc::getuid() }
}
pub fn user() -> bool {
    // SAFETY: both calls just read this process's credentials.
    unsafe { libc::getuid() != 0 && libc::getuid() == libc::geteuid() }
}
pub fn public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (18..=19).contains(&b))
        || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99))))
}
fn ip(args: &[&str]) -> Option<Value> {
    let out = Command::new("/usr/bin/ip")
        .args(["-j", "-4"])
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.len() > 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}
pub(crate) fn device(ipaddr: Ipv4Addr, mark: u32) -> Option<String> {
    let row = ip(&[
        "route",
        "get",
        &ipaddr.to_string(),
        "mark",
        &mark.to_string(),
    ])?;
    row[0]["dev"]
        .as_str()
        .filter(|s| assignments::iface(s))
        .map(str::to_owned)
}

fn addresses() -> BTreeMap<Ipv4Addr, String> {
    let mut list = BTreeMap::new();
    if let Some(Value::Array(rows)) = ip(&["address", "show"]) {
        for row in rows {
            if let (Some(name), Some(addresses)) = (
                row["ifname"].as_str().filter(|s| assignments::iface(s)),
                row["addr_info"].as_array(),
            ) {
                for a in addresses {
                    if let Some(local) = a["local"].as_str().and_then(|v| v.parse().ok()) {
                        let item = list.entry(local).or_insert_with(|| name.to_owned());
                        if item != name {
                            item.clear();
                        }
                    }
                }
            }
        }
    }
    list
}
pub(crate) fn tunnel(name: &str) -> bool {
    if !assignments::iface(name) || name == "lo" {
        return false;
    }
    if Path::new("/sys/class/net")
        .join(name)
        .join("tun_flags")
        .is_file()
    {
        return true;
    }
    let Some(j) = ip(&["-d", "link", "show", "dev", name]) else {
        return false;
    };
    matches!(
        j[0]["linkinfo"]["info_kind"].as_str(),
        Some("tun" | "wireguard" | "xfrm" | "amneziawg")
    )
}
fn scope_ok(path: &str, mode: Mode, route: &str, dns: &str) -> bool {
    let Some((parent, unit)) = path.rsplit_once('/') else {
        return false;
    };
    let Some(id) = unit.strip_suffix(".scope") else {
        return false;
    };
    let numbered = |s: &str| id.strip_prefix(s).and_then(assignments::id).is_some();
    match mode {
        Mode::System | Mode::Vpn => {
            parent == "app.slice" && numbered("viavpn-") && route == "vpn" && dns.is_empty()
        }
        Mode::Direct => {
            parent == "novpn.slice" && numbered("novpn-") && route == "direct" && dns == "direct"
        }
        Mode::SystemDns => {
            parent == "novpn.slice/novpn-systemdns.slice"
                && numbered("novpn-")
                && route == "direct"
                && dns == "system"
        }
        Mode::Strict => {
            parent == "novpn.slice"
                && id
                    .strip_prefix("novpn-torrent-")
                    .is_some_and(|s| s.len() == 16 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                && route == "direct"
                && dns == "torrent"
        }
    }
}
pub struct Network {
    pub mode: Mode,
    pub scope: String,
    pub wan: String,
    pub resolvers: Vec<Ipv4Addr>,
    pub mark: u32,
    interfaces: BTreeMap<Ipv4Addr, String>,
}
fn primary_dns(contents: &str, dev: &str) -> Vec<Ipv4Addr> {
    let mut found = Vec::new();
    for line in contents.lines() {
        let Some((ip, iface)) = line
            .trim()
            .strip_prefix("server=")
            .and_then(|s| s.split_once('@'))
        else {
            continue;
        };
        if iface != dev {
            continue;
        }
        if let Ok(a) = ip.parse() {
            if public(a) && !found.contains(&a) {
                found.push(a);
            }
        }
        if found.len() == 2 {
            break;
        }
    }
    found
}
impl Network {
    pub fn verified(mode: Mode) -> Result<Self, Failure> {
        let id = uid();
        let data = fs::read_to_string("/proc/self/cgroup").map_err(|_| Failure::Scope)?;
        let prefix = format!("0::/user.slice/user-{id}.slice/user@{id}.service/");
        let group = data.trim().strip_prefix(&prefix).ok_or(Failure::Scope)?;
        if !scope_ok(
            group,
            mode,
            &env::var("NOVPN_ROUTE").unwrap_or_default(),
            &env::var("NOVPN_DNS").unwrap_or_default(),
        ) {
            return Err(Failure::Scope);
        }
        let wan = fs::read_to_string("/run/novpn/iface")
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut secure = false;
        let mark = if mode.marked() {
            if !assignments::iface(&wan) || wan == "lo" {
                return Err(Failure::Route);
            }
            let raw = fs::read_to_string("/run/novpn/policy.json").map_err(|_| Failure::Scope)?;
            let config: Value = serde_json::from_str(&raw).map_err(|_| Failure::Scope)?;
            let m = config["MARK"].as_str().ok_or(Failure::Scope)?;
            // A rule changed on disk but not applied yet is not safe to probe.
            let text = fs::read_to_string("/etc/novpn.conf").map_err(|_| Failure::Scope)?;
            let settings = assignments::parse(&text).map_err(|_| Failure::Scope)?;
            if matches!(mode, Mode::Direct | Mode::Strict) {
                let policy =
                    crate::dns_policy::DnsPolicy::parse(&settings).map_err(|_| Failure::Scope)?;
                secure = policy.secure();
                let live = fs::read_to_string("/run/novpn/dns.conf").unwrap_or_default();
                if secure != live.starts_with("# novpn-dot-")
                    || secure && !policy.runtime_matches(&live, &wan, m)
                {
                    return Err(Failure::Scope);
                }
            }
            let mark = |raw: &str| {
                if let Some(h) = raw.strip_prefix("0x") {
                    u32::from_str_radix(h, 16)
                } else {
                    raw.parse()
                }
            };
            let current = mark(m).ok().filter(|v| *v != 0).ok_or(Failure::Scope)?;
            if settings
                .get("MARK")
                .is_some_and(|s| mark(s).ok() != Some(current))
            {
                return Err(Failure::Scope);
            }
            current
        } else {
            0
        };
        if mode == Mode::Vpn
            && !device(Ipv4Addr::new(1, 1, 1, 1), 0).is_some_and(|d| d != wan && tunnel(&d))
        {
            return Err(Failure::Tunnel);
        }
        let resolvers = match mode {
            Mode::Strict => {
                let text = fs::read_to_string("/etc/resolv.conf").map_err(|_| Failure::Scope)?;
                let ips: Vec<_> = text
                    .lines()
                    .filter_map(|s| s.strip_prefix("nameserver "))
                    .collect();
                if secure && ips == ["127.0.0.56"] {
                    vec![crate::dot::STUB]
                } else if !secure && ips == ["1.1.1.1", "1.0.0.1"] {
                    vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)]
                } else {
                    return Err(Failure::Scope);
                }
            }
            Mode::Direct if secure => {
                let mounted = fs::read_to_string("/etc/resolv.conf").map_err(|_| Failure::Scope)?;
                if mounted
                    .lines()
                    .filter_map(|s| s.strip_prefix("nameserver "))
                    .collect::<Vec<_>>()
                    != ["127.0.0.57"]
                {
                    return Err(Failure::Scope);
                }
                vec![crate::dot::STUB]
            }
            Mode::Direct => primary_dns(
                &fs::read_to_string("/run/novpn/dns.conf")
                    .or_else(|_| fs::read_to_string("/etc/novpn-dns.conf"))
                    .unwrap_or_default(),
                &wan,
            ),
            _ => Vec::new(),
        };
        let net = Self {
            mode,
            scope: group.rsplit('/').next().unwrap_or("").to_string(),
            wan,
            mark,
            resolvers,
            interfaces: addresses(),
        };
        net.socket(false)?;
        net.socket(true)?;
        Ok(net)
    }
    pub fn socket(&self, udp: bool) -> Result<Socket, Failure> {
        let s = if udp {
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        } else {
            Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        }
        .map_err(|_| Failure::Scope)?;
        if s.mark().ok() != Some(self.mark) {
            return Err(Failure::Mark);
        }
        if self.mode == Mode::Strict {
            let at_create = if self.resolvers == [crate::dot::STUB] {
                None
            } else {
                Some(self.wan.as_bytes())
            };
            if s.device().map_err(|_| Failure::Binding)?.as_deref() != at_create {
                return Err(Failure::Binding);
            }
        }
        Ok(s)
    }
    pub fn check(&self, s: &Socket, address: Ipv4Addr) -> Result<String, Failure> {
        if !public(address) {
            return Err(Failure::Private);
        }
        let dev = device(address, self.mark).ok_or(Failure::Route)?;
        if self.mode.marked() && dev != self.wan {
            return Err(Failure::Route);
        }
        if self.mode == Mode::Vpn {
            if dev == self.wan || !tunnel(&dev) {
                return Err(Failure::Tunnel);
            }
            // No silent fall-through to a physical device if the tunnel dies.
            s.bind_device(Some(dev.as_bytes()))
                .map_err(|_| Failure::Binding)?;
        }
        Ok(dev)
    }
    pub fn interface(&self, s: &Socket) -> Option<String> {
        let ip = s.local_addr().ok()?.as_socket_ipv4()?.ip().to_owned();
        self.interfaces.get(&ip).filter(|n| !n.is_empty()).cloned()
    }
}
// The service counts packet egress after policy routing. Only collect bytes
// from this disposable group, without exposing other applications or addresses.
pub struct Meter {
    reader: BufReader<UnixStream>,
    scope: String,
    gen: String,
}
impl Meter {
    pub fn open(env: &Network) -> Option<Self> {
        let s = UnixStream::connect(format!("/run/novpn/traffic-{}.sock", uid())).ok()?;
        s.set_read_timeout(Some(Duration::from_millis(1300))).ok()?;
        let mut m = Self {
            reader: BufReader::new(s),
            scope: env.scope.clone(),
            gen: String::new(),
        };
        let raw = m.sample()?;
        m.gen = raw["generation"].as_str()?.to_owned();
        raw["values"][&m.scope].as_object()?;
        Some(m)
    }
    fn sample(&mut self) -> Option<Value> {
        let mut line = String::new();
        (&mut self.reader)
            .take(1024 * 1024)
            .read_line(&mut line)
            .ok()?;
        if !line.ends_with('\n') {
            return None;
        }
        serde_json::from_str(&line).ok()
    }
    pub fn finish(&mut self) -> Option<Vec<String>> {
        let start = Instant::now();
        // Drain queued one-second samples and wait for the next full tick.
        let mut last = None;
        while start.elapsed() < Duration::from_millis(1350) {
            let at = Instant::now();
            let Some(v) = self.sample() else { break };
            if v["generation"].as_str() != Some(&self.gen) {
                return None;
            }
            last = Some(v);
            if at.elapsed() >= Duration::from_millis(20) {
                break;
            }
        }
        observed(&last?, &self.scope)
    }
}
fn observed(v: &Value, key: &str) -> Option<Vec<String>> {
    let totals = &v["values"][key];
    let mut out = Vec::new();
    let mut add = |field: &str, device: &str| -> Option<()> {
        if totals[field].as_u64()? > 0 && assignments::iface(device) {
            out.push(device.to_owned())
        }
        Some(())
    };
    add("wan", v["iface"].as_str()?)?;
    for (i, d) in v["devices"].as_array()?.iter().enumerate() {
        add(&format!("dev{i}_"), d.as_str()?)?;
    }
    if totals["other"].as_u64()? > 0 {
        out.push("Другой интерфейс".to_string());
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_dns_to_arbitrary_or_unbound_targets() {
        assert_eq!(primary_dns("server=1.1.1.1@tun0\nserver=10.1.1.1@eth0\nserver=1.0.0.1@eth0\nserver=1.0.0.1@eth0\nserver=/bad/9.9.9.9","eth0"),vec![Ipv4Addr::new(1,0,0,1)]);
        for s in [
            "127.0.0.1",
            "192.0.2.3",
            "10.0.0.1",
            "198.18.96.5",
            "169.254.169.254",
            "100.65.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!public(s.parse().unwrap()));
        }
    }
    #[test]
    fn real_launcher_only() {
        assert!(scope_ok(
            "novpn.slice/novpn-25.scope",
            Mode::Direct,
            "direct",
            "direct"
        ));
        assert!(!scope_ok(
            "novpn.slice/novpn-25.scope",
            Mode::System,
            "vpn",
            ""
        ));
        assert!(scope_ok(
            "app.slice/viavpn-793.scope",
            Mode::System,
            "vpn",
            ""
        ));
        assert!(scope_ok(
            "novpn.slice/novpn-systemdns.slice/novpn-41.scope",
            Mode::SystemDns,
            "direct",
            "system"
        ));
        assert!(scope_ok(
            "novpn.slice/novpn-torrent-0123456789ab0123.scope",
            Mode::Strict,
            "direct",
            "torrent"
        ));
        assert!(!scope_ok(
            "novpn.slice/novpn-torrent-x.scope",
            Mode::Strict,
            "direct",
            "torrent"
        ));
    }
    #[test]
    fn own_counters_only() {
        let v = serde_json::json!({"iface":"eth0","devices":["tun0"],"values":{"ours":{"wan":0,"other":0,"dev0_":42},"foreign":{"wan":133}}});
        assert_eq!(observed(&v, "ours").unwrap(), vec!["tun0"]);
        assert!(observed(&v, "absent").is_none());
    }
}
