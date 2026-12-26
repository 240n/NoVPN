//! Validate structure before repairing a table. During an ordinary handover
//! replace only the address/interface sets in a single nft transaction.
use crate::{
    assignments::id,
    config::{Config, Prefix, RUN},
    invalid,
    json::{Document, Value},
    nft::Client,
    route_guard, session,
    support::store,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::IpAddr,
};

type Range = (bool, u128, u128);
fn canonical(mut ranges: Vec<Range>) -> Vec<Range> {
    ranges.sort_unstable();
    let mut result: Vec<Range> = Vec::new();
    for (v4, lo, hi) in ranges {
        if let Some((ipv4, _, last)) = result.last_mut() {
            if *ipv4 == v4 && lo <= last.saturating_add(1) {
                *last = hi.max(*last);
                continue;
            }
        }
        result.push((v4, lo, hi));
    }
    result
}
fn element(v: Value<'_>) -> io::Result<Range> {
    if let Some(s) = v.text() {
        return Ok(Prefix::parse(s)?.interval());
    }
    if v.has("prefix") {
        let p = v.get("prefix");
        let s = p.get("addr").text().ok_or_else(invalid)?;
        let n = p.get("len").number().ok_or_else(invalid)?;
        return Ok(Prefix::parse(&format!("{s}/{n}"))?.interval());
    }
    let mut ends = v.get("range").array();
    let mut ip = || ends.next()?.text()?.parse::<IpAddr>().ok();
    let (a, b) = (ip().ok_or_else(invalid)?, ip().ok_or_else(invalid)?);
    if a.is_ipv4() != b.is_ipv4() || a > b || ends.next().is_some() {
        return Err(invalid());
    }
    Ok((a.is_ipv4(), Prefix::integer(a), Prefix::integer(b)))
}

#[derive(Default)]
struct Table {
    chains: BTreeSet<String>,
    counts: BTreeMap<String, usize>,
    jumps: BTreeSet<String>,
    sets: BTreeSet<String>,
    ranges: Vec<Range>,
    uplinks: Vec<String>,
    drop_rule: bool,
}
impl Table {
    fn parse(doc: &str) -> io::Result<Self> {
        let doc = Document::parse(doc)?;
        let rows = doc.root().get("nftables");
        if !rows.is_array() {
            return Err(invalid());
        }
        let mut state = Self::default();
        for row in rows.array() {
            if let Some(chain) = row.get("chain").get("name").text() {
                state.chains.insert(chain.into());
            }
            let set = row.get("set");
            if let Some(name) = set.get("name").text() {
                state.sets.insert(name.into());
                for e in set.get("elem").array() {
                    match name {
                        "uplink" => state.uplinks.push(e.text().ok_or_else(invalid)?.into()),
                        "via4" | "via6" => state.ranges.push(element(e)?),
                        _ => (),
                    }
                }
            }
            let rule = row.get("rule");
            if let Some(chain) = rule.get("chain").text() {
                *state.counts.entry(chain.into()).or_default() += 1;
                for expr in rule.get("expr").array() {
                    if chain == "session" {
                        if let Some(to) = expr.get("jump").get("target").text() {
                            state.jumps.insert(to.into());
                        }
                    }
                    if chain == "direct_guard" && expr.has("drop") {
                        state.drop_rule = true
                    }
                }
            }
        }
        Ok(state)
    }
    fn count(&self, name: &str) -> usize {
        self.counts.get(name).copied().unwrap_or_default()
    }
    fn healthy(&self) -> bool {
        self.drop_rule
            && self.chains.contains("session")
            && self.sets.contains("via4")
            && self.sets.contains("via6")
            && !self.uplinks.is_empty()
            && [
                ("output", 2),
                ("nat_post", 1),
                ("mss_post", 3),
                ("direct_guard", 6),
                ("direct_mss", 1),
            ]
            .iter()
            .all(|(chain, n)| self.count(chain) >= *n)
    }
    fn load(client: &Client) -> io::Result<Self> {
        match client.json(&["list", "table", "inet", "novpn"]) {
            Ok(doc) => Self::parse(&doc),
            Err(error) => {
                // Recreate only a genuinely missing table. A transient read
                // failure must not discard live Steam chains and counters.
                let tables = Document::parse(&client.json(&["list", "tables", "inet"])?)?;
                let rows = tables.root().get("nftables");
                if !rows.is_array()
                    || rows
                        .array()
                        .any(|r| r.get("table").get("name").text() == Some("novpn"))
                {
                    return Err(error);
                }
                Ok(Self::default())
            }
        }
    }
}

pub fn dns_ready(client: &Client) -> bool {
    client
        .json(&["list", "table", "ip", "novpn_dns"])
        .and_then(|d| Table::parse(&d))
        .is_ok_and(|t| {
            t.count("intercept") >= 2 && t.count("guard") >= 3 && t.count("local_only") >= 2
        })
}

pub fn reconcile(
    client: &Client,
    cfg: &Config,
    iface: &str,
    starting: bool,
    targets: &BTreeSet<Prefix>,
) -> io::Result<()> {
    let t = if starting {
        Table::default()
    } else {
        Table::load(client)?
    };
    let create = starting || !t.healthy();
    if create
        || t.uplinks != [iface]
        || canonical(t.ranges.clone()) != canonical(targets.iter().map(Prefix::interval).collect())
    {
        let text = targets
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let script = route_guard::transaction(
            if create { "create" } else { "update" },
            &cfg.mark_text,
            iface,
            &text,
        )?;
        client.send(&script)?;
    }
    if create {
        store("/run/novpn/nft.created", "1\n", 0o644)?
    }
    if !starting {
        for f in fs::read_dir(RUN)? {
            let f = f?;
            let Some(uid) = f
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("mark-"))
                .and_then(id)
            else {
                continue;
            };
            let chain = format!("u{uid}");
            if create
                || t.count(&chain) < 2
                || !t.jumps.contains(&chain)
                || session::changed(uid, cfg.bpf)?
            {
                session::attach(client, cfg, uid, true)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_are_idempotent() {
        let d=Document::parse(r#"[{"prefix":{"addr":"8.8.8.0","len":24}},{"range":["8.8.9.0","8.8.9.254"]},"8.8.9.255","2001:db8::1"]"#).unwrap();
        let data = d.root().array().map(|v| element(v).unwrap()).collect();
        let expected = vec![
            Prefix::parse("8.8.8.0/23").unwrap().interval(),
            Prefix::parse("2001:db8::1").unwrap().interval(),
        ];
        assert_eq!(canonical(data), canonical(expected));
    }
    #[test]
    fn dropping_a_rule_invalidates_the_guard() {
        let mut t = Table::parse(
            r#"{"nftables":[{"rule":{"chain":"direct_guard","expr":[{"drop":null}]}}]}"#,
        )
        .unwrap();
        assert!(t.drop_rule);
        t.chains.insert("session".into());
        t.sets.extend(["via4".into(), "via6".into()]);
        t.uplinks.push("labWan".into());
        for (c, n) in [
            ("output", 2),
            ("nat_post", 1),
            ("mss_post", 3),
            ("direct_guard", 6),
            ("direct_mss", 1),
        ] {
            t.counts.insert(c.into(), n);
        }
        assert!(t.healthy());
        t.drop_rule = false;
        assert!(!t.healthy());
    }
}
