//! Generate one nftables transaction. No arbitrary nft syntax or caller-supplied
//! device paths. The kernel keeps enforcing it even when the listener is gone.
//! Keep the uplink, explicit VPN exceptions and fallback drop in the same table.
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::net::IpAddr;

const MAX_INPUT: u64 = 256 * 1024;
pub(crate) const TLS_PEERS: &str = "1.1.1.1, 1.0.0.1, 1.1.1.2, 1.0.0.2";

fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

pub(crate) fn transaction(
    op: &str,
    raw_mark: &str,
    iface: &str,
    networks: &str,
) -> io::Result<String> {
    let mark = match raw_mark.strip_prefix("0x") {
        Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => u32::from_str_radix(hex, 16),
        _ if raw_mark.bytes().all(|b| b.is_ascii_digit()) => raw_mark.parse::<u32>(),
        _ => return Err(invalid()),
    }
    .map_err(|_| invalid())?;
    if mark == 0
        || iface.is_empty()
        || iface.len() > 15
        || !iface.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_alphanumeric() || b == b'_' || (i > 0 && matches!(b, b'-' | b'.'))
        })
    {
        return Err(invalid());
    }
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for line in networks.lines() {
        let (raw, len) = line.split_once('/').ok_or_else(invalid)?;
        let addr = raw.parse::<IpAddr>().map_err(|_| invalid())?;
        let bits = len.parse::<u8>().map_err(|_| invalid())?;
        let (list, width) = if addr.is_ipv4() {
            (&mut v4, 32)
        } else {
            (&mut v6, 128)
        };
        if bits == 0 || bits > width {
            return Err(invalid());
        }
        list.push(format!("{addr}/{bits}"));
    }
    let mut script = match op {
        "create" => format!(
            r#"table inet novpn
delete table inet novpn
table inet novpn {{
    set uplink {{ type ifname; }}
    set via4 {{ type ipv4_addr; flags interval; auto-merge; }}
    set via6 {{ type ipv6_addr; flags interval; auto-merge; }}
    # Remember the precise WAN tuple while it is active. The kernel may
    # generate a final RST without a socket, mark or valid conntrack entry.
    # Keep DoT capacity separate from high-churn application connections.
    set direct_dot {{ type ipv4_addr . inet_service . ipv4_addr; flags dynamic,timeout; timeout 5m; gc-interval 30s; size 4096; }}
    set direct_tcp4 {{ type ipv4_addr . inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 5m; gc-interval 30s; size 65536; }}
    set direct_tcp6 {{ type ipv6_addr . inet_service . ipv6_addr . inet_service; flags dynamic,timeout; timeout 5m; gc-interval 30s; size 65536; }}
    chain output {{
        type route hook output priority mangle - 10; policy accept;
        meta mark 0x4a420004-0x4a420007 return
        # A missing zone must never let a direct lookup claim a system DNS tuple.
        meta mark {mark:#x} udp dport 53 oifname "lo" ip daddr {{ 127.0.0.53, 127.0.0.55, 127.0.0.56, 127.0.0.57 }} ct zone != {{ 0x4e54, 0x4e55 }} counter drop
        ct mark {mark:#x} meta mark set ct mark return
        jump session
    }}
    chain session {{
    }}
    # Classify outbound UDP questions before conntrack. Reuse the
    # existing socket/cgroup policy, including --dns=system. At this
    # stage there is no connection mark. The normal output hook still
    # commits it after the private resolver has selected its zone.
    chain local_classify {{
        type filter hook output priority raw - 3; policy accept;
        udp dport 53 oifname "lo" ip daddr 127.0.0.53 meta mark != 0x4a420004-0x4a420007 jump session
        udp dport 53 oifname != "lo" meta mark != 0x4a420004-0x4a420007 jump session
    }}
    chain nat_post {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname @uplink meta mark {mark:#x} masquerade
    }}
    chain direct_guard {{
        oifname "lo" return
        meta oifkind "bridge" ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }} return
        meta oifkind "bridge" ip6 daddr {{ fc00::/7, fe80::/10 }} return
        ip daddr @via4 return
        ip6 daddr @via6 return
        counter drop
    }}
    chain direct_mss {{
        meta mark {mark:#x} tcp flags syn tcp option maxseg size set rt mtu
        tcp dport 853 meta mark {mark:#x} ip daddr {{ {TLS_PEERS} }} update @direct_dot {{ ip saddr . tcp sport . ip daddr }} return
        meta mark {mark:#x} meta l4proto tcp goto remember_tcp
    }}
    chain remember_tcp {{
        update @direct_tcp4 {{ ip saddr . tcp sport . ip daddr . tcp dport }} return
        update @direct_tcp6 {{ ip6 saddr . tcp sport . ip6 daddr . tcp dport }} return
        # No room for a new protected flow. Do not admit it untracked.
        counter drop
    }}
    chain orphan_reset {{
        # A live socket can legitimately use a different route, including ViaVPN.
        meta skuid 0-4294967294 return
        tcp dport 853 ip saddr . tcp sport . ip daddr @direct_dot counter drop
        ip saddr . tcp sport . ip daddr . tcp dport @direct_tcp4 counter drop
        ip6 saddr . tcp sport . ip6 daddr . tcp dport @direct_tcp6 counter drop
    }}
    chain mss_post {{
        type filter hook postrouting priority mangle; policy accept;
        oifname @uplink goto direct_mss
        meta mark {mark:#x} goto direct_guard
        ct mark {mark:#x} goto direct_guard
        meta iif 0 meta mark 0 tcp flags & rst == rst goto orphan_reset
    }}
}}
"#
        ),
        // Replace sets atomically without dropping Steam chains, live
        // sessions, counters or the final deny rule during a handover.
        "update" => String::from(
            "flush set inet novpn uplink\nflush set inet novpn via4\nflush set inet novpn via6\n",
        ),
        _ => return Err(invalid()),
    };
    script.push_str(&format!(
        "add element inet novpn uplink {{ \"{iface}\" }}\n"
    ));
    for (set, values) in [("via4", v4), ("via6", v6)] {
        if !values.is_empty() {
            script.push_str(&format!(
                "add element inet novpn {set} {{ {} }}\n",
                values.join(", ")
            ));
        }
    }
    Ok(script)
}

pub fn render(op: &OsStr, mark: &OsStr, iface: &OsStr) -> io::Result<()> {
    let mut data = String::new();
    io::stdin().take(MAX_INPUT + 1).read_to_string(&mut data)?;
    if data.len() as u64 > MAX_INPUT {
        return Err(invalid());
    }
    let text = transaction(
        op.to_str().ok_or_else(invalid)?,
        mark.to_str().ok_or_else(invalid)?,
        iface.to_str().ok_or_else(invalid)?,
        &data,
    )?;
    io::stdout().write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_direct_flows_can_be_dropped() {
        let s = transaction("create", "8228", "eth0", "2.21.0.0/16\n2001:db8::1/128\n").unwrap();
        assert!(s.contains("oifname @uplink goto direct_mss"));
        assert!(s.contains("meta mark 0x2024 goto direct_guard"));
        assert!(s.contains("ct mark 0x2024 goto direct_guard"));
        assert!(s.contains("via4 { 2.21.0.0/16 }") && s.contains("via6 { 2001:db8::1/128 }"));
        assert!(s.contains("ip6 daddr @via6 return\n        counter drop"));
        assert_eq!(s.matches("counter drop").count(), 6);
    }

    #[test]
    fn late_resets_are_limited_to_known_socketless_direct_flows_off_uplink() {
        let s = transaction("create", "0x9999", "wan0", "").unwrap();
        let key = "ip saddr . tcp sport . ip daddr";
        assert!(s.contains("flags dynamic,timeout; timeout 5m; gc-interval 30s; size 4096;"));
        assert!(s.contains(&format!(
            "tcp dport 853 meta mark 0x9999 ip daddr {{ {TLS_PEERS} }} update @direct_dot {{ {key} }}"
        )));
        let post = s.split_once("chain mss_post {").unwrap().1;
        let reset = post
            .find("meta iif 0 meta mark 0 tcp flags & rst == rst goto orphan_reset")
            .unwrap();
        assert!(post.find("oifname @uplink goto direct_mss").unwrap() < reset);
        let late = s.split_once("chain orphan_reset {").unwrap().1;
        assert!(late.find("meta skuid").unwrap() < late.find("counter drop").unwrap());
        assert!(late.contains(&format!("tcp dport 853 {key} @direct_dot counter drop")));
        assert!(s.contains("meta mark 0x9999 meta l4proto tcp goto remember_tcp"));
        for (family, ip) in [(4, "ip"), (6, "ip6")] {
            let tuple = format!("{ip} saddr . tcp sport . {ip} daddr . tcp dport");
            assert!(s.contains(&format!("update @direct_tcp{family} {{ {tuple} }} return")));
            assert!(late.contains(&format!("{tuple} @direct_tcp{family} counter drop")));
        }
        let update = transaction("update", "0x9999", "wan1", "").unwrap();
        assert!(!update.contains("direct_dot"));
        assert!(!update.contains("direct_tcp"));
    }

    #[test]
    fn unzoned_direct_udp_cannot_taint_a_system_dns_tuple() {
        let s = transaction("create", "0x9999", "wan0", "").unwrap();
        let hook = s
            .split("chain output {")
            .nth(1)
            .unwrap()
            .split("chain session {")
            .next()
            .unwrap();
        let guard = hook.find(r#"meta mark 0x9999 udp dport 53 oifname "lo" ip daddr { 127.0.0.53, 127.0.0.55, 127.0.0.56, 127.0.0.57 } ct zone != { 0x4e54, 0x4e55 } counter drop"#).unwrap();
        assert!(guard > hook.find("meta mark 0x4a420004-0x4a420007 return").unwrap());
        assert!(
            guard
                < hook
                    .find("ct mark 0x9999 meta mark set ct mark return")
                    .unwrap()
        );
        assert!(guard < hook.find("jump session").unwrap());
        assert_eq!(hook.matches("drop").count(), 1);
    }

    #[test]
    fn a_change_replaces_only_the_sets() {
        let s = transaction("update", "0x9999", "wan-1.42", "").unwrap();
        assert!(!s.contains("chain") && !s.contains("delete"));
        assert_eq!(s.matches("flush set").count(), 3);
        assert!(s.contains("uplink { \"wan-1.42\" }"));
    }

    #[test]
    fn shared_stub_and_external_dns_use_early_classification() {
        let s = transaction("create", "0x9999", "wan0", "").unwrap();
        let raw = s
            .split("chain local_classify {")
            .nth(1)
            .unwrap()
            .split('}')
            .next()
            .unwrap();
        assert!(raw.contains("hook output priority raw - 3"));
        assert!(raw.contains("udp dport 53 oifname \"lo\" ip daddr 127.0.0.53 meta mark != 0x4a420004-0x4a420007 jump session"));
        assert!(raw.contains(
            "udp dport 53 oifname != \"lo\" meta mark != 0x4a420004-0x4a420007 jump session"
        ));
        assert_eq!(raw.matches("jump session").count(), 2);
        assert!(!raw.contains("set ") && !raw.contains("ct mark"));
    }

    #[test]
    fn rejects_script_text_bad_marks_and_default_exceptions() {
        for input in [
            "0.0.0.0/0",
            "::/0",
            "127.0.0.1/33",
            "192.0.2.0/24 }\nflush ruleset",
            "a.b",
        ] {
            assert!(transaction("create", "0x1", "eth0", input).is_err());
        }
        for iface in ["", "-dev", "foo bar", "eth\"0", "waytoolongforadev"] {
            assert!(transaction("create", "1", iface, "").is_err());
        }
        for mark in ["0", "0x0", "-1", "1; flush ruleset", "4294967296"] {
            assert!(transaction("create", mark, "eth0", "").is_err());
        }
    }
}
