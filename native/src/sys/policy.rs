//! Only change default routes and rules owned by protocol 242 and matching
//! our complete selectors. Do not flush a table shared with another client.
use crate::{
    config::{physical, Policy, Prefix},
    invalid,
    rtnl::{Attrs, Message, Netlink, CREATE, EXCL, REPLACE, V4, V6},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::IpAddr,
    path::Path,
};

const PROTO: u8 = 242;
const MAIN: u32 = 254;
const GET_LINK: u16 = 18;
const NEW_ROUTE: u16 = 24;
const DEL_ROUTE: u16 = 25;
const GET_ROUTE: u16 = 26;
const RTM_F_CLONED: u32 = 0x200;
const NEW_RULE: u16 = 32;
const DEL_RULE: u16 = 33;
const GET_RULE: u16 = 34;

pub fn families() -> impl Iterator<Item = u8> {
    std::iter::once(V4).chain(Path::new("/proc/sys/net/ipv6").exists().then_some(V6))
}

#[derive(Debug)]
struct Link {
    name: String,
    up: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    index: u32,
    via: Option<IpAddr>,
    metric: u32,
}
pub struct Routes {
    links: BTreeMap<u32, Link>,
    available: Vec<Route>,
    owned: BTreeMap<u8, Vec<Route>>,
}
impl Routes {
    pub fn snapshot(nl: &mut Netlink, p: &Policy, stop: bool) -> io::Result<Self> {
        let mut state = Self {
            links: BTreeMap::new(),
            available: Vec::new(),
            owned: BTreeMap::new(),
        };
        if !stop {
            nl.dump(GET_LINK, 0, |data| {
                if data.len() < 16 {
                    return Err(invalid());
                }
                let a = Attrs::parse(&data[16..])?;
                let Some(name) = a.text(3) else { return Ok(()) };
                if !physical(name)
                    || !Path::new("/sys/class/net")
                        .join(name)
                        .join("device")
                        .exists()
                {
                    return Ok(());
                }
                let kind = a
                    .get(18)
                    .map(Attrs::parse)
                    .transpose()?
                    .and_then(|i| i.text(1));
                if !matches!(kind, None | Some("wireless"))
                    || u16::from_ne_bytes(data[2..4].try_into().unwrap()) != 1
                {
                    return Ok(());
                }
                let index = u32::from_ne_bytes(data[4..8].try_into().unwrap());
                let up = u32::from_ne_bytes(data[8..12].try_into().unwrap()) & 1 != 0
                    && a.get(16) == Some(&[6]);
                state.links.insert(
                    index,
                    Link {
                        name: name.into(),
                        up,
                    },
                );
                Ok(())
            })?;
        }
        for af in families() {
            nl.dump(GET_ROUTE, af, |data| {
                if data.len() < 12 || data[0] != af {
                    return Err(invalid());
                }
                let a = Attrs::parse(&data[12..])?;
                let table = a.n(15).unwrap_or(data[4].into());
                let default =
                    data[1..4] == [0, 0, 0] && a.get(1).is_none_or(|ip| ip.iter().all(|b| *b == 0));
                if table != p.table && (stop || table != MAIN || !default) {
                    return Ok(());
                }
                let flags = u32::from_ne_bytes(data[8..12].try_into().unwrap());
                // Linux can include per-destination cache entries (e.g. learned
                // path MTUs) alongside configured routes. Only skip these in
                // dumps. A direct RTM_GETROUTE lookup can itself be cloned.
                if flags & RTM_F_CLONED != 0 {
                    return Ok(());
                }
                let route = Route {
                    index: a.n(4).unwrap_or_default(),
                    via: a.addr(5, af),
                    metric: a.n(6).unwrap_or_default(),
                };
                if table == p.table {
                    if default
                        && data[5] == PROTO
                        && matches!((data[7], route.via), (1, Some(_)) | (7, None))
                        && a.get(9).is_none()
                    {
                        state.owned.entry(af).or_default().push(route)
                    } else if !stop {
                        return Err(io::Error::other(format!(
                            "В таблице {} обнаружены посторонние маршруты. Они не изменены.",
                            p.table
                        )));
                    }
                } else if flags & 17 == 0
                    && data[7] == 1
                    && route.via.is_some_and(|ip| {
                        !ip.is_loopback() && !ip.is_multicast() && !ip.is_unspecified()
                    })
                    && state.links.get(&route.index).is_some_and(|link| link.up)
                {
                    state.available.push(route);
                }
                Ok(())
            })?;
        }
        state.available.sort_by_key(|r| r.metric);
        Ok(state)
    }
    pub fn choose(&self, pinned: Option<&str>, previous: &str) -> io::Result<String> {
        let mut best = BTreeSet::new();
        let mut metric = None;
        for r in &self.available {
            if !matches!(r.via, Some(IpAddr::V4(_))) {
                continue;
            }
            let name = self.links[&r.index].name.as_str();
            if let Some(target) = pinned {
                if name == target {
                    return Ok(name.into());
                }
            } else if *metric.get_or_insert(r.metric) == r.metric {
                best.insert(name);
            }
        }
        if best.contains(previous) {
            return Ok(previous.into());
        }
        if best.len() == 1 {
            return Ok(best.first().unwrap().to_string());
        }
        Err(io::Error::other(if best.is_empty() {
            "Нет выбранного Ethernet или Wi-Fi со шлюзом IPv4."
        } else {
            "Одинаковые метрики. Выберите физический адаптер."
        }))
    }

    pub fn reconcile(&self, nl: &mut Netlink, p: &Policy, iface: Option<&str>) -> io::Result<()> {
        for af in families() {
            let existing = self.owned.get(&af).map(Vec::as_slice).unwrap_or(&[]);
            let Some(name) = iface else {
                for route in existing {
                    Self::change(nl, p, af, route, false, false)?
                }
                continue;
            };
            let empty = Route {
                index: 0,
                via: None,
                metric: if af == V6 { 1024 } else { 0 },
            };
            let mut desired = self
                .available
                .iter()
                .find(|r| {
                    self.links[&r.index].name == name
                        && r.via.is_some_and(|ip| ip.is_ipv4() == (af == V4))
                })
                .cloned()
                .unwrap_or_else(|| empty.clone());
            desired.metric = empty.metric;
            let same = |r: &Route| {
                r.via == desired.via
                    && (desired.via.is_none() || r.index == desired.index)
                    && r.metric == desired.metric
            };
            if !existing.iter().any(same) {
                Self::change(
                    nl,
                    p,
                    af,
                    &desired,
                    true,
                    existing.iter().any(|r| r.metric == desired.metric),
                )?;
                println!(
                    "IPv{} · {name} · {}",
                    if af == V4 { 4 } else { 6 },
                    desired
                        .via
                        .map(|ip| ip.to_string())
                        .unwrap_or("нет шлюза".into())
                );
            }
            for route in existing.iter().filter(|r| r.metric != desired.metric) {
                Self::change(nl, p, af, route, false, false)?;
            }
        }
        Ok(())
    }
    fn change(
        nl: &mut Netlink,
        p: &Policy,
        af: u8,
        route: &Route,
        add: bool,
        replace: bool,
    ) -> io::Result<()> {
        let mut m = Message::new(af);
        m.0[4] = p.table as u8;
        m.0[5] = PROTO;
        m.0[7] = if route.via.is_some() { 1 } else { 7 };
        if let Some(ip) = route.via {
            m.number(4, route.index);
            m.addr(5, ip)
        }
        if route.metric != 0 {
            m.number(6, route.metric)
        }
        let (op, flags) = if add {
            (NEW_ROUTE, CREATE | if replace { REPLACE } else { EXCL })
        } else {
            (DEL_ROUTE, 0)
        };
        nl.change(op, flags, m)
            .map_err(|e| io::Error::other(format!("Netlink route table {} af {af}: {e}", p.table)))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    Guard,
    Exception(Prefix),
    Local,
    Uplink,
}
impl Rule {
    fn message(self, p: &Policy, af: u8) -> Message {
        let mut m = Message::new(af);
        let (priority, table) = match self {
            Self::Guard => (p.priority + 2, 0),
            Self::Local => {
                m.number(14, 1);
                (p.priority, MAIN)
            }
            Self::Uplink => (p.priority + 1, p.table),
            Self::Exception(dst) => {
                m.0[1] = dst.len;
                m.addr(1, dst.ip);
                (p.priority - 1, MAIN)
            }
        };
        m.0[4] = table as u8;
        m.0[7] = if self == Self::Guard { 7 } else { 1 };
        m.number(6, priority);
        m.number(10, p.mark);
        m.number(16, u32::MAX);
        m.put(21, &[PROTO]);
        m
    }
    fn parse(p: &Policy, head: &[u8], a: &Attrs<'_>) -> Option<Self> {
        let prio = a.n(6)?;
        let table = a.n(15).unwrap_or(head[4].into());
        let action = head[7];
        if head[2] != 0
            || head[3] != 0
            || head[8..12] != [0; 4]
            || !a.only(&[1, 6, 10, 14, 15, 16, 18, 21])
            || a.get(21) != Some(&[PROTO])
            || a.n(10) != Some(p.mark)
            || a.n(16).unwrap_or(u32::MAX) != u32::MAX
        {
            return None;
        }
        let suppress = a.n(14).unwrap_or(u32::MAX);
        if prio == p.priority - 1
            && table == MAIN
            && action == 1
            && suppress == u32::MAX
            && head[1] != 0
        {
            let ip = a.addr(1, head[0])?;
            return Some(Self::Exception(Prefix { ip, len: head[1] }));
        }
        if head[1] != 0 || a.get(1).is_some() {
            return None;
        }
        match (prio, table, action, suppress) {
            (n, MAIN, 1, 1) if n == p.priority => Some(Self::Local),
            (n, t, 1, u32::MAX) if n == p.priority + 1 && t == p.table => Some(Self::Uplink),
            (n, 0, 7, u32::MAX) if n == p.priority + 2 => Some(Self::Guard),
            _ => None,
        }
    }
}

pub fn reconcile_rules(
    nl: &mut Netlink,
    p: &Policy,
    targets: Option<&BTreeSet<Prefix>>,
) -> io::Result<()> {
    for af in families() {
        let mut need = BTreeSet::new();
        if let Some(nets) = targets {
            need.extend([Rule::Guard, Rule::Local, Rule::Uplink]);
            need.extend(
                nets.iter()
                    .filter(|s| s.ip.is_ipv4() == (af == V4))
                    .copied()
                    .map(Rule::Exception),
            )
        }
        let mut remove = Vec::new();
        nl.dump(GET_RULE, af, |data| {
            if data.len() < 12 || data[0] != af {
                return Err(invalid());
            }
            let a = Attrs::parse(&data[12..])?;
            if let Some(rule) = Rule::parse(p, data, &a) {
                if !need.remove(&rule) {
                    remove.push(rule)
                }
            } else if targets.is_some()
                && (a
                    .n(6)
                    .is_some_and(|n| (p.priority - 1..=p.priority + 2).contains(&n))
                    || a.n(15).unwrap_or(data[4].into()) == p.table)
            {
                return Err(io::Error::other(
                    "Приоритет или таблицу NoVPN занимает чужое правило.",
                ));
            }
            Ok(())
        })?;
        // Terminal rule first when adding, last when removing. A duplicate
        // does not cause a gap. Never delete or flush a foreign selector.
        for rule in need {
            nl.change(NEW_RULE, CREATE | EXCL, rule.message(p, af))
                .map_err(|e| io::Error::other(format!("add {rule:?} af {af}: {e}")))?;
        }
        remove.sort_by_key(|r| *r == Rule::Guard);
        for rule in remove {
            nl.change(DEL_RULE, 0, rule.message(p, af))
                .map_err(|e| io::Error::other(format!("del {rule:?} af {af}: {e}")))?;
        }
    }
    Ok(())
}
#[cfg(test)]
#[path = "../../../tests/native_policy.rs"]
mod kernel;
#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            mark: 0x2024,
            priority: 1000,
            table: 100,
        }
    }
    #[test]
    fn exact_rule_ownership() {
        for af in [V4, V6] {
            let p = policy();
            let dst = Prefix::parse(if af == V4 {
                "1.2.3.4/32"
            } else {
                "2001:db8::/32"
            })
            .unwrap();
            let read = |m: &Message| Rule::parse(&p, &m.0, &Attrs::parse(&m.0[12..]).unwrap());
            for rule in [Rule::Guard, Rule::Uplink, Rule::Local, Rule::Exception(dst)] {
                let mut m = rule.message(&p, af);
                assert_eq!(read(&m), Some(rule));
                let mut foreign = m.0.clone();
                foreign[7] = 2;
                assert_eq!(read(&Message(foreign)), None);
                m.number(20, 1000);
                assert_eq!(read(&m), None);
            }
        }
    }
    #[test]
    fn stable_uplink_on_ties() {
        let mut r = Routes {
            links: BTreeMap::new(),
            available: vec![],
            owned: BTreeMap::new(),
        };
        for (index, name) in [(1, "lan0"), (2, "wifi0")] {
            r.links.insert(
                index,
                Link {
                    name: name.into(),
                    up: true,
                },
            );
            r.available.push(Route {
                index,
                via: Some("10.0.0.1".parse().unwrap()),
                metric: 1,
            });
        }
        assert_eq!(r.choose(None, "wifi0").unwrap(), "wifi0");
        assert!(r.choose(None, "gone").is_err());
        assert_eq!(r.choose(Some("lan0"), "").unwrap(), "lan0");
        assert!(r.choose(Some("tun0"), "").is_err());
    }
}
