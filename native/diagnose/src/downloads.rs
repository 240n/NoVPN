//! Optional user-initiated SteamPipe check. No launcher, route policy,
//! download, game or session needs to be restarted. Never accept a URL,
//! hostname, port or address from argv, the UI or a DNS additional section.
use crate::{
    cloudflare::SERVERS,
    dns, dot, launch_command,
    measure::{self, Network},
    plan,
    report::{Attempt, Failure, Mode},
    transport,
};
use serde_json::{json, Value};
use socket2::SockRef;
use std::{
    collections::HashSet,
    fs,
    io::{BufRead, Read, Write},
    net::Ipv4Addr,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[allow(dead_code)]
#[path = "../../split/src/wire.rs"]
pub(crate) mod wire;

use wire::{CHECK_ADDRESSES as PER_NAME, CHECK_NAMES as LIMIT};
const NOVPN: &str = "/usr/local/bin/novpn";
type Candidates = Vec<(String, Vec<Ipv4Addr>)>;
type Sources = (String, Candidates); // history, directory, examples (offline only)

/// With a tunnel, ask the same two resolvers as the Steam splitter,
/// exclusively through that tunnel. Without one, a standalone reachability
/// test uses direct authenticated DoT and cannot publish a routing preference.
fn path(net: &Network) -> Result<Option<String>, Failure> {
    let a = measure::device(SERVERS[0], 0).ok_or(Failure::Route)?;
    if measure::device(SERVERS[1], 0).as_ref() != Some(&a) {
        return Err(Failure::Route);
    }
    if a == net.wan {
        Ok(None)
    } else if measure::tunnel(&a) {
        Ok(Some(a))
    } else {
        Err(Failure::Tunnel)
    }
}
fn direct_lookup(
    net: &Network,
    server: Ipv4Addr,
    name: &str,
    until: Instant,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    if net.mode != Mode::Direct {
        return Err(Failure::Scope);
    }
    let s = net.socket(false)?;
    let dev = net.check(&s, server)?;
    s.bind_device(Some(dev.as_bytes()))
        .map_err(|_| Failure::Binding)?;
    let mut tls = dot::connect(s, server, until).map_err(Failure::transport)?;
    let bound = || {
        let s = SockRef::from(&tls.sock.stream);
        s.mark().ok() == Some(net.mark)
            && s.device().ok().flatten().as_deref() == Some(dev.as_bytes())
            && net.interface(&s).as_ref() == Some(&dev)
    };
    if !bound() {
        return Err(Failure::Binding);
    }
    let mut id = [0; 2];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut id))
        .map_err(Failure::dns_io)?;
    let q = dns::query(name, u16::from_be_bytes(id))?;
    let a = dot::exchange(&mut tls, &q, until).map_err(dot::ExchangeError::diagnostic)?;
    Ok((q, a))
}
/// Negative answers and filtered private/unspecified addresses (including
/// Cloudflare's 0.0.0.0) must neither be probed nor retried as outages.
fn negative(name: &str, query: &[u8], reply: &[u8]) -> bool {
    wire::matches_query(query, reply, query.len())
        && matches!(
            dns::parse(name, u16::from_be_bytes([query[0], query[1]]), reply),
            Err(Failure::Name | Failure::DnsRefused | Failure::NoAddress | Failure::Private)
        )
}
fn resolve(net: &Network, name: &str, deadline: Instant) -> Vec<Ipv4Addr> {
    // Never mix the encrypted Security DNS fallback into VPN port 53.
    let peers = if net.mode == Mode::Direct {
        &dot::SERVERS[..]
    } else {
        &SERVERS[..]
    };
    for (offset, &ip) in peers.iter().enumerate() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let cap = Duration::from_millis(1700);
        let until = if net.mode == Mode::Direct {
            dot::attempt_until(now, deadline, cap, peers.len() - offset)
        } else {
            deadline.min(now + cap)
        };
        let reply = match net.mode {
            Mode::Vpn => dns::ask_wire(net, name, ip, until, &mut Attempt::new(name)),
            Mode::Direct => direct_lookup(net, ip, name, until),
            _ => break,
        };
        let (q, a) = match reply {
            Ok(pair) => pair,
            Err(Failure::Protocol) if net.mode == Mode::Direct => break,
            Err(_) => continue,
        };
        if let Some((mut ips, _)) = wire::content_addresses(&q, &a) {
            ips.truncate(PER_NAME);
            return ips;
        }
        if negative(name, &q, &a) {
            break;
        }
    }
    Vec::new()
}
fn names(net: &Network, device: Option<&str>) -> Sources {
    let (examples, hosts) = plan::download_names();
    let (source, hosts) = match (examples, device) {
        (false, _) => ("history", hosts),
        (true, None) => ("examples", hosts),
        (true, Some(device)) => {
            let Some(items) = crate::directory::names(net, device) else {
                // A failed catalogue is never a reason to try it directly
                // or contact unrelated hosts. Preserve the previous choice.
                return ("unavailable".into(), Vec::new());
            };
            ("directory", items)
        }
    };
    let deadline = Instant::now() + Duration::from_millis(3500);
    thread::scope(|scope| {
        let jobs: Vec<_> = hosts
            .into_iter()
            .take(LIMIT)
            .map(|name| {
                scope.spawn(move || {
                    let ips = resolve(net, &name, deadline);
                    (name, ips)
                })
            })
            .collect();
        (
            source.to_owned(),
            jobs.into_iter().filter_map(|job| job.join().ok()).collect(),
        )
    })
}
pub(crate) fn vpn_names() -> Result<Value, Failure> {
    let net = Network::verified(Mode::Vpn)?;
    let Some(dev) = path(&net)? else {
        return Err(Failure::Tunnel);
    };
    let answers = names(&net, Some(&dev));
    if path(&net)?.as_ref() != Some(&dev) {
        return Err(Failure::Route);
    }
    Ok(json!(answers))
}

fn checked(data: &[u8]) -> Result<Sources, Failure> {
    if data.len() > 4096 {
        return Err(Failure::Protocol);
    }
    let (source, rows): Sources = serde_json::from_slice(data).map_err(|_| Failure::Protocol)?;
    if source == "unavailable" && rows.is_empty() {
        return Ok((source, rows));
    }
    if !matches!(source.as_str(), "history" | "directory") {
        return Err(Failure::Protocol);
    }
    let mut seen = HashSet::new();
    if rows.is_empty()
        || rows.len() > LIMIT
        || rows.iter().any(|(host, ips)| {
            !wire::content(host)
                || !seen.insert(host)
                || ips.len() > PER_NAME
                || ips
                    .iter()
                    .enumerate()
                    .any(|(i, ip)| !measure::public(*ip) || ips[..i].contains(ip))
        })
    {
        return Err(Failure::Protocol);
    }
    Ok((source, rows))
}

fn via_tunnel() -> Result<Sources, Failure> {
    let args = ["vpn".into(), "--steam-sources".into()];
    let output = launch_command(Mode::Vpn, &args)
        .map_err(|_| Failure::Scope)?
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| Failure::Tunnel)?;
    if !output.status.success() {
        return Err(Failure::Tunnel);
    }
    checked(&output.stdout)
}

fn generation() -> Option<u64> {
    let output = Command::new(NOVPN)
        .args(["--apps", "steam-network"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    std::str::from_utf8(&output.stdout)
        .ok()?
        .trim()
        .parse()
        .ok()
        .filter(|n| *n != 0)
}
fn save(stamp: u64, rankings: &[u64]) -> bool {
    let mut input = stamp.to_string();
    for key in rankings {
        input.push_str(&format!(" {key}"));
    }
    let Ok(mut child) = Command::new(NOVPN)
        .args(["--apps", "steam-prefer"])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut s| s.write_all(input.as_bytes()).is_ok());
    child
        .wait_with_output()
        .is_ok_and(|out| sent && out.status.success() && out.stdout == b"saved\n")
}

fn status(result: Result<u16, Failure>) -> String {
    match result {
        Ok(200..=299) => "ok".into(),
        Err(Failure::Status(n)) => format!("http-{n}"),
        Err(Failure::Tls) => "tls".into(),
        Err(Failure::Timeout | Failure::TlsTimeout | Failure::Deadline) => "timeout".into(),
        Err(Failure::Tcp) => "tcp".into(),
        Err(
            Failure::Scope
            | Failure::Mark
            | Failure::Binding
            | Failure::Route
            | Failure::Private
            | Failure::Tunnel,
        ) => "route".into(),
        _ => "invalid".into(),
    }
}

fn probe(net: &Network, sources: Candidates, deadline: Instant) -> Vec<Value> {
    let mut rows = Vec::new();
    // Bound parallelism and time independently. Try the first IP of each
    // name together, then its alternatives. No benchmark or file transfer.
    for index in 0..PER_NAME {
        thread::scope(|scope| {
            let mut jobs = Vec::new();
            for (host, ips) in &sources {
                if index == 0 && ips.is_empty() {
                    rows.push(json!({"host":host,"status":"dns"}));
                }
                let Some(&ip) = ips.get(index) else { continue };
                jobs.push(scope.spawn(move || {
                    let start = Instant::now();
                    let until = deadline.min(start + Duration::from_millis(2400));
                    let result = if start < until {
                        transport::steam_head(net, host, ip, until)
                    } else {
                        Err(Failure::Deadline)
                    };
                    (host, ip, status(result), start.elapsed().as_millis() as u64)
                }));
            }
            for job in jobs {
                let Ok((host, ip, code, ms)) = job.join() else {
                    continue;
                };
                let first = code == "ok"
                    && !rows
                        .iter()
                        .any(|r| r["host"] == *host && r["status"] == "ok");
                rows.push(json!({"host":host,"ip":ip,"status":code,"ms":ms,"first":first}));
            }
        });
    }
    rows
}

// The DNS launcher isolates /etc/resolv.conf in a user namespace. Root on
// the systemd socket is unmapped there. Keep all authenticated IPC in the
// original process, never relax SO_PEERCRED or let an unscoped process open
// a network socket. A separate checkpoint protects the interval between
// the directory lookup and the direct HTTPS probes.
fn worker() -> Result<Value, Failure> {
    let deadline = Instant::now() + Duration::from_secs(16);
    let net = Network::verified(Mode::Direct)?;
    let before = path(&net)?;
    let (source, sources) = if before.is_some() {
        via_tunnel()?
    } else {
        names(&net, None)
    };
    if path(&net)? != before {
        return Err(Failure::Route);
    }
    if source == "unavailable" {
        return Ok(json!({"schema":1,"state":"error","rows":[],"reason":"directory"}));
    }
    if before.is_some() {
        let mut reply = [0];
        let mut out = std::io::stdout().lock();
        out.write_all(b"ready\n")
            .and_then(|_| out.flush())
            .map_err(|_| Failure::Scope)?;
        drop(out);
        std::io::stdin()
            .read_exact(&mut reply)
            .map_err(|_| Failure::Scope)?;
        if reply != [1] || path(&net)? != before {
            return Err(Failure::Route);
        }
    }
    let rows = probe(&net, sources, deadline);
    let state = if path(&net)? != before {
        "changed"
    } else if before.is_none() {
        "offline"
    } else {
        "unsaved"
    };
    Ok(
        json!({"schema":1,"state":state,"source":source,"examples":source=="examples","via":if before.is_some() {"vpn"} else {"dot"}, "rows":rows}),
    )
}

fn verified_keys(result: &Value) -> Result<Vec<u64>, Failure> {
    let rows = result["rows"].as_array().ok_or(Failure::Protocol)?;
    if result["schema"] != 1
        || result["via"] != "vpn"
        || !matches!(result["source"].as_str(), Some("history" | "directory"))
        || rows.is_empty()
        || rows.len() > LIMIT * PER_NAME
    {
        return Err(Failure::Protocol);
    }
    let mut keys = Vec::new();
    let mut counts = std::collections::HashMap::new();
    for row in rows {
        let host = row["host"]
            .as_str()
            .filter(|h| wire::content(h))
            .ok_or(Failure::Protocol)?;
        let count = counts.entry(host).or_insert(0);
        *count += 1;
        if *count > PER_NAME || counts.len() > LIMIT {
            return Err(Failure::Protocol);
        }
        if row["status"] == "dns" && row.get("ip").is_none() {
            continue;
        }
        let ip = row["ip"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .filter(|ip| measure::public(*ip))
            .ok_or(Failure::Protocol)?;
        if row["status"] == "ok" {
            let key = wire::edge_key(host, ip);
            if keys.contains(&key) {
                return Err(Failure::Protocol);
            }
            keys.push(key);
        }
    }
    Ok(keys)
}

fn supervise() -> Result<Value, Failure> {
    let stamp = generation();
    let mut child = launch_command(Mode::Direct, &["direct".into(), "steam-downloads".into()])
        .map_err(|_| Failure::Scope)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|_| Failure::Scope)?;
    let result = (|| {
        let mut input = child.stdin.take().ok_or(Failure::Scope)?;
        let data = child.stdout.take().ok_or(Failure::Scope)?;
        let mut reader = std::io::BufReader::new(data.take(16385));
        let mut line = Vec::new();
        reader
            .read_until(b'\n', &mut line)
            .map_err(|_| Failure::Scope)?;
        let checkpoint = line == b"ready\n";
        if checkpoint {
            if stamp.is_some() && generation() != stamp {
                return Err(Failure::Route);
            }
            input.write_all(&[1]).map_err(|_| Failure::Scope)?;
            line.clear();
        }
        drop(input);
        reader.read_to_end(&mut line).map_err(|_| Failure::Scope)?;
        if line.len() > 16000 {
            return Err(Failure::Protocol);
        }
        let report: Value = serde_json::from_slice(&line).map_err(|_| Failure::Protocol)?;
        if report["state"] == "unsaved" && !checkpoint {
            return Err(Failure::Protocol);
        }
        Ok(report)
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| Failure::Scope)?;
    let mut report = result?;
    if !status.success() {
        return Err(Failure::Scope);
    }
    if report["state"] == "unsaved" {
        if let Some(id) = stamp {
            let keys = verified_keys(&report)?;
            report["state"] = Value::from(if generation() != Some(id) {
                "changed"
            } else if !save(id, &keys) {
                "unsaved"
            } else if keys.is_empty() {
                "empty"
            } else {
                "saved"
            });
        }
    }
    Ok(report)
}
pub(crate) fn check(inside: bool) -> Value {
    (if inside { worker() } else { supervise() }).unwrap_or_else(|e| {
        json!({"schema":1,"state":"error","rows":[],
        "reason": if e == Failure::Tunnel {"tunnel"} else {"route"}})
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn summary(rows: Value) -> Value {
        json!({"schema":1,"via":"vpn","source":"directory","state":"unsaved","rows":rows})
    }

    #[test]
    fn supervised_check_only_ranks_verified_addresses_in_order() {
        let h = "cache1-fra1.steamcontent.com";
        let other = "cache3-fra1.steamcontent.com";
        let report = summary(json!([
            {"host":h,"ip":"151.8.8.8","status":"timeout"},
            {"host":other,"ip":"151.8.8.8","status":"ok"},
            {"host":h,"ip":"151.8.8.9","status":"ok"},
            {"host":h,"ip":"151.8.8.7","status":"ok"},
            {"host":"cache5-fra1.steamcontent.com","status":"dns"},
        ]));
        assert_eq!(
            verified_keys(&report).unwrap(),
            [
                wire::edge_key(other, [151, 8, 8, 8].into()),
                wire::edge_key(h, [151, 8, 8, 9].into()),
                wire::edge_key(h, [151, 8, 8, 7].into()),
            ]
        );
        assert!(verified_keys(&summary(json!([{"host":h,"status":"dns"}])))
            .unwrap()
            .is_empty());
    }
    #[test]
    fn unsafe_or_non_vpn_reports_never_publish() {
        let host = "cache1-fra1.steamcontent.com";
        let row = json!({"host":host,"ip":"151.8.8.8","status":"ok"});
        for bad in [
            summary(json!([])),
            summary(json!([row, row])),
            summary(json!([{"host":"fake.test","ip":"151.8.8.8","status":"ok"}])),
            summary(json!([{"host":host,"ip":"127.0.0.1","status":"ok"}])),
            summary(json!([{"host":host,"ip":"198.18.96.5","status":"ok"}])),
            summary(json!([{"host":host,"status":"ok"}])),
        ] {
            assert!(verified_keys(&bad).is_err());
        }
        for (field, value) in [
            ("via", json!("dot")),
            ("source", json!("examples")),
            ("schema", json!(0)),
        ] {
            let mut bad = summary(json!([row]));
            bad[field] = value;
            assert!(verified_keys(&bad).is_err());
        }
        for (n, addresses) in [(LIMIT + 1, 1), (1, PER_NAME + 1)] {
            let mut list = Vec::new();
            for node in 1..=n {
                for num in 1..=addresses {
                    list.push(json!({"host":format!("cache{node}-fra1.steamcontent.com"),"ip":format!("151.8.8.{num}"),"status":"ok"}));
                }
            }
            assert!(verified_keys(&summary(Value::Array(list))).is_err());
        }
    }
    #[test]
    fn filtered_download_is_neither_a_candidate_nor_an_outage() {
        let host = "cache1-fra1.steamcontent.com";
        let q = dns::query(host, 83).unwrap();
        let mut a = q.clone();
        a[2] |= 0x80;
        a[3] = 0x80;
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 0, 0, 0, 0]);
        assert!(wire::content_addresses(&q, &a).is_none());
        assert!(negative(host, &q, &a));
        a.pop();
        assert!(!negative(host, &q, &a));
    }

    #[test]
    fn valid_no_data_does_not_trigger_another_cloudflare_request() {
        let host = "cache1-fra1.steamcontent.com";
        let query = dns::query(host, 37).unwrap();
        let mut reply = query.clone();
        reply[2] |= 0x80;
        for code in [0, 3, 5] {
            reply[3] = 0x80 | code;
            assert!(negative(host, &query, &reply));
        }
        reply[3] = 0x82;
        assert!(!negative(host, &query, &reply)); // SERVFAIL
        reply[3] = 0x80;
        reply[2] |= 2;
        assert!(!negative(host, &query, &reply)); // truncated
        reply[2] &= !2;
        reply[7] = 1;
        assert!(!negative(host, &query, &reply)); // missing first answer
        reply[7] = 0;
        reply[1] ^= 1;
        assert!(!negative(host, &query, &reply)); // wrong ID
        assert!(!negative(host, &[], &[]));
    }
    #[test]
    fn accept_only_a_small_fixed_set_of_cache_candidates() {
        let sample = "cache1-fra1.steamcontent.com";
        let a = json!([
            "history",
            [
                [sample, ["151.8.8.8", "151.8.8.9"]],
                ["steampipe.akamaized.net", ["151.8.8.8"]],
                ["google2.cdn.steampipe.steamcontent.com", []]
            ]
        ]);
        assert_eq!(checked(a.to_string().as_bytes()).unwrap().1[0].1.len(), 2);
        for bad in [
            json!([]),
            json!([[sample, ["10.1.1.1"]]]),
            json!([[sample, ["198.18.96.5"]]]),
            json!([[sample, ["127.0.0.1"]]]),
            json!([[sample, ["1.2.3.4", "1.2.3.4"]]]),
            json!([[sample, []], [sample, []]]),
            json!([[sample, ["1.2.3.4", "1.2.3.5", "1.2.3.6", "1.2.3.7"]]]),
            json!([["store.steampowered.com", ["1.2.3.4"]]]),
            json!([["cache1-fra1.steamcontent.com.example.com", ["1.2.3.4"]]]),
            json!([["cache1-fra1.steamcontent.com:443", ["1.2.3.4"]]]),
        ] {
            assert!(checked(json!(["directory", bad]).to_string().as_bytes()).is_err());
        }
        assert!(checked(&[0; 4097]).is_err());
        assert!(checked(br#"["unavailable",[]]"#).is_ok());
        assert!(checked(br#"["directory",[]]"#).is_err());
        for v in [
            json!("unavailable"),
            json!("examples"),
            json!("url"),
            json!(false),
        ] {
            assert!(checked(json!([v, a[1]]).to_string().as_bytes()).is_err());
        }
    }
    #[test]
    fn no_redirects_or_soft_failures_are_counted_as_success() {
        assert_eq!(status(Ok(200)), "ok");
        for e in [
            Failure::Status(302),
            Failure::Status(403),
            Failure::Tls,
            Failure::Route,
            Failure::Tcp,
            Failure::Timeout,
            Failure::Private,
        ] {
            assert_ne!(status(Err(e)), "ok");
        }
    }
}
