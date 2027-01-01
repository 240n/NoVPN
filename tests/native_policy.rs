//! Explicit opt-in integration test. Parent creates a private network
//! namespace. The child refuses to touch a non-empty or inherited stack.
use super::*;
use std::process::Command;
fn ip(args: &str) -> String {
    let out = Command::new("/usr/bin/ip")
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
#[ignore = "run with cargo test --bin novpn-core -- --ignored"]
fn isolated_kernel_policy() {
    let ns = std::fs::read_link("/proc/self/ns/net").unwrap();
    let Ok(parent) = std::env::var("NOVPN_POLICY_CHILD") else {
        assert_ne!(crate::uid(), 0);
        let ok = Command::new("/usr/bin/unshare")
            .args(["--user", "--map-root-user", "--net"])
            .arg(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "isolated_kernel_policy"])
            .env("NOVPN_POLICY_CHILD", ns)
            .status()
            .unwrap();
        assert!(ok.success());
        return;
    };
    assert_ne!(ns, Path::new(&parent));
    assert_ne!(ns, std::fs::read_link("/proc/1/ns/net").unwrap_or_default());
    assert_eq!(crate::uid(), 0);
    assert_eq!(ip("-o link").lines().count(), 1);
    assert!(std::fs::read_to_string("/proc/self/uid_map")
        .unwrap()
        .split_whitespace()
        .nth(1)
        .is_some_and(|s| s != "0"));
    let p = Policy {
        mark: 0x2024,
        priority: 1000,
        table: 100,
    };
    let mut nl = Netlink::open().unwrap();
    ip("link set lo up");
    ip("link add lab0 type dummy");
    ip("link set lab0 up");
    ip("address add 192.0.2.2/24 dev lab0");
    ip("-6 address add 2001:db8:1::2/64 dev lab0 nodad");
    ip("-4 rule add priority 1200 fwmark 0x88 lookup 202");
    let index = ip("-o link show lab0")
        .split(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let nets = ["8.8.8.8", "2.21.0.0/16", "2001:db8::/32"]
        .iter()
        .map(|s| Prefix::parse(s).unwrap())
        .collect();
    for alive in [false, true, true, false, true] {
        let mut routes = Routes::snapshot(&mut nl, &p, false).unwrap();
        if alive {
            routes.links.insert(
                index,
                Link {
                    name: "lab0".into(),
                    up: true,
                },
            );
            for next in ["192.0.2.1", "2001:db8:1::1"] {
                routes.available.push(Route {
                    index,
                    via: Some(next.parse().unwrap()),
                    metric: 10,
                });
            }
        }
        routes.reconcile(&mut nl, &p, Some("lab0")).unwrap();
        reconcile_rules(&mut nl, &p, Some(&nets)).unwrap();
        if alive {
            assert!(nl
                .direct("1.1.1.1".parse().unwrap(), p.mark, index)
                .unwrap());
        }
        for family in ["-4", "-6"] {
            let table = ip(&format!("{family} route show table 100"));
            assert_eq!(table.lines().count(), 1, "{table}");
            assert!(
                if alive {
                    table.contains("dev lab0")
                } else {
                    table.contains("unreachable")
                },
                "{table}"
            );
            let rules = ip(&format!("{family} rule"));
            assert_eq!(
                rules.matches("fwmark 0x2024").count(),
                if family == "-4" { 5 } else { 4 },
                "{rules}"
            );
            assert!(rules.contains("unreachable"), "{rules}");
        }
    }
    ip("-4 rule del priority 1002 fwmark 0x2024 type unreachable protocol 242");
    reconcile_rules(&mut nl, &p, Some(&nets)).unwrap();
    assert!(ip("-4 rule").contains("unreachable"));
    // A configured host route with an MTU is still foreign, even if its
    // prefix and MTU match a cached path discovered during a download.
    ip("-4 route add 198.51.100.1 dev lab0 table 100 mtu 1492");
    assert!(Routes::snapshot(&mut nl, &p, false).is_err());
    reconcile_rules(&mut nl, &p, None).unwrap();
    Routes::snapshot(&mut nl, &p, true)
        .unwrap()
        .reconcile(&mut nl, &p, None)
        .unwrap();
    assert!(ip("-4 rule").contains("fwmark 0x88"));
    assert!(!ip("-4 rule").contains("0x2024"));
    assert!(!ip("-6 rule").contains("0x2024"));
    let main = ip("-4 route show table 100");
    assert!(!main.contains("default") && main.contains("198.51.100.1"));
}
