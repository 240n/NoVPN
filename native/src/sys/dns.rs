//! A secure listener has a distinct address. Verify both UDP/TCP sockets
//! belong to the service before switching any application's DNS.
use crate::{
    assignments::id,
    config::{self, Config, UPLINK},
    dns_tunnels::{self, Client as TunnelClient, Entry},
    invalid,
    nft::Client,
    read,
    support::root,
};
use std::{
    env, fs, io, os::unix::process::CommandExt, path::Path, process::Command, time::Duration,
};

const RUNTIME: &str = "/run/novpn/dns.conf";
pub fn template(cfg: &Config, dev: &str) -> String {
    let mut text = secure_template(dev, &cfg.mark_text, cfg.dns_policy.adapter);
    if cfg.dns_policy.happ {
        // The resolver and its owner compare the same canonical rule snapshot.
        // A list-only edit restarts the worker, even if routes did not change.
        text.push_str("# novpn-happ-dot-v1\n");
        for name in cfg.happ_direct.split_ascii_whitespace() {
            text.push_str(&format!("# direct {name}\n"));
        }
        for name in &cfg.names {
            text.push_str(&format!("# via {name}\n"));
        }
    }
    text
}
fn secure_template(dev: &str, mark: &str, adapter: bool) -> String {
    // Not even an accidentally started dnsmasq can reach a cleartext server.
    let scope = if adapter {
        "# novpn-adapter-dot-v1\n"
    } else {
        ""
    };
    format!("# novpn-dot-v1 {dev} {mark}\n{scope}no-resolv\nno-poll\nlisten-address=127.0.0.56\nbind-interfaces\nport=53\n")
}
pub fn serve() -> io::Result<()> {
    if crate::euid() == 0 || crate::euid() != crate::uid() {
        return Err(invalid());
    }
    let cfg = Config::load()?;
    let runtime = fs::read_to_string(RUNTIME)?;
    if cfg.dns_tls {
        let dev = read(UPLINK)?;
        if !config::physical(&dev)
            || !cfg
                .dns_policy
                .runtime_matches(&runtime, &dev, &cfg.mark_text)
            || runtime != template(&cfg, &dev)
        {
            return Err(invalid());
        }
        return Err(Command::new("/usr/local/lib/novpn/novpn-diagnose")
            .arg("--serve-dot")
            .exec());
    }
    if runtime.starts_with("# novpn-dot-") {
        return Err(invalid());
    }
    Err(Command::new("/usr/bin/dnsmasq")
        .args([
            "--keep-in-foreground",
            "--pid-file",
            "--conf-file=/run/novpn/dns.conf",
        ])
        .exec())
}

// The ordinary socket is selected by the kernel's output interface after
// policy routing. Never match a loopback, forwarded packet or tunnel by name
// pattern, mark, application UID, or a guessed list of domains. A distinct
// listener prevents a normal lookup from gaining access to the private stub.
// All set elements are kernel indices, never names interpolated from a
// process. This prevents a different tunnel reusing a name from receiving
// DNS before its ownership is established. Sets are replaced atomically.
const SETS: [(&str, &str, &str); 3] = [
    ("inet", "novpn_dns", "dns_watched"),
    ("ip", "novpn_dns", "dns_encrypted"),
    ("inet", "novpn_dot", "dns_outside"),
];

fn members(name: &str, entries: &[Entry]) -> Vec<u32> {
    if name == "dns_encrypted" {
        let devices = entries.iter().map(|e| e.device).collect::<Vec<_>>();
        return dns_tunnels::choose(&devices, entries)
            .ok()
            .flatten()
            .into_iter()
            .map(|d| d.index)
            .collect();
    }
    entries
        .iter()
        .filter(|e| {
            e.device.up
                && match name {
                    "dns_watched" => e.client != TunnelClient::Other,
                    "dns_outside" => e.client == TunnelClient::Other,
                    _ => false,
                }
        })
        .map(|e| e.device.index)
        .collect()
}
fn update(family: &str, table: &str, name: &str, indices: &[u32]) -> String {
    let mut out = format!("flush set {family} {table} {name}\n");
    if !indices.is_empty() {
        let ids = indices
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!(
            "add element {family} {table} {name} {{ {ids} }}\n"
        ));
    }
    out
}
pub fn sync_tunnels(client: &Client, entries: &[Entry]) -> io::Result<()> {
    let mut batch = String::new();
    for (family, table, name) in SETS {
        let wanted = members(name, entries);
        let text = client.json(&["list", "set", family, table, name])?;
        let doc = crate::json::Document::parse(&text)?;
        let rows = doc.root().get("nftables");
        let set = rows
            .array()
            .map(|r| r.get("set"))
            .find(|r| r.get("name").text() == Some(name))
            .ok_or_else(invalid)?;
        let mut current = Vec::new();
        for element in set.get("elem").array() {
            // libnftables can render an interface index as its live name.
            let idx = element
                .number()
                .and_then(|i| u32::try_from(i).ok())
                .or_else(|| {
                    element.text().and_then(|name| {
                        entries
                            .iter()
                            .find(|e| e.device.name.text() == name)
                            .map(|e| e.device.index)
                    })
                })
                .unwrap_or(0);
            current.push(idx);
        }
        current.sort_unstable();
        if current != wanted {
            batch.push_str(&update(family, table, name, &wanted))
        }
    }
    if !batch.is_empty() {
        client.send(&batch)?
    }
    Ok(())
}

// A resolver can keep sending UDP questions from the same socket across a
// route change. Conntrack normally reuses the first DNAT for the entire
// tuple. Give *only* the adapter's UDP requests and our local replies their
// own zone before conntrack. The VPN keeps its original zone, marks and DNS.
// TCP sessions cannot migrate between resolvers (see auto_fence below).
const AUTO_UDP: &str = r#"    chain auto_udp {
        type filter hook output priority raw - 1; policy accept;
        udp dport 53 oifname @uplink ct zone set 0x4e56 return
        udp dport 53 oifname != "lo" meta mark @direct@ socket mark @direct@ ct zone set 0x4e56
        udp sport 535 oifname "lo" ip saddr 127.0.0.58 ct zone set 0x4e56
        udp sport 535 oifname "lo" ip6 saddr ::1 ct zone set 0x4e56
    }
"#;

fn adapter_rules(iface: &str, happ: bool, mark: &str) -> String {
    // At a tunnel handover an ordinary UDP flow can keep its old DNAT.
    // Send unmarked queries on both paths to the *same* listener. Select the
    // encrypted leg per question. Explicit direct groups bypass selection.
    // sing-box can replace BOTH packet and conntrack marks on UDP before
    // DNAT when it uses a different output mark. Snapshot only explicitly
    // marked external DNS after the NoVPN slice exemptions. Restore during
    // NAT as well as after the client hook (NAT can run before or after it).
    // Keep direct UDP separate before conntrack, including the reply path.
    // A redirecting VPN may stamp a reply from our split listener with the
    // same numeric mark as NoVPN. Only clear that stale connection mark
    // for an unmarked, original-direction question to our own split DNAT.
    // Never edit marks on forwarded traffic or on a native VPN connection.
    let split = if happ {
        format!(
            r#"    set dns_watched {{ type iface_index; }}
    set dns_intent {{ typeof ct id; flags dynamic,timeout; timeout 3s; size 16384; }}
    chain split_udp {{
        type filter hook output priority raw - 1; policy accept;
        udp dport 53 oifname != "lo" meta mark {mark} ct zone set 0x4e56
        udp sport 535 oifname "lo" ip saddr 127.0.0.58 ct zone set 0x4e56
        udp sport 535 oifname "lo" ip6 saddr ::1 ct zone set 0x4e56
    }}
    chain split_reply {{
        type filter hook output priority mangle - 11; policy accept;
        udp dport 53 meta mark 0 socket mark 0 ct direction original ct status dnat ct reply proto-src 536 ct reply ip saddr 127.0.0.59 ct mark {mark} counter ct mark set 0
        udp dport 53 meta mark 0 socket mark 0 ct direction original ct status dnat ct reply proto-src 536 ct reply ip6 saddr ::1 ct mark {mark} counter ct mark set 0
    }}
    chain direct_intent {{
        type filter hook output priority mangle - 8; policy accept;
        udp dport 53 oifname != "lo" meta mark {mark} ct zone != 0x4e56 counter reject
        udp dport 53 oifname != "lo" meta mark {mark} ct id != 0 update @dns_intent {{ ct id }} return
        udp dport 53 oifname != "lo" meta mark {mark} counter reject
        udp dport 53 meta mark != {mark} ct id @dns_intent counter reject
    }}
    chain direct_restore {{
        type route hook output priority mangle + 1; policy accept;
        udp dport {{ 53, 535, 536 }} meta mark != {mark} ct direction original ct original proto-dst 53 ct id @dns_intent meta mark set {mark} ct mark set meta mark
    }}
    chain happ_dns {{
        type nat hook output priority mangle - 5; policy accept;
        udp dport 53 meta mark != {mark} ct id @dns_intent meta mark set {mark} ct mark set meta mark
        meta oif @dns_watched meta mark != {mark} ct mark != {mark} meta nfproto ipv4 meta l4proto {{ udp, tcp }} th dport 53 counter dnat ip to 127.0.0.59:536
        meta oif @dns_watched meta mark != {mark} ct mark != {mark} meta nfproto ipv6 meta l4proto {{ udp, tcp }} th dport 53 counter dnat ip6 to [::1]:536
        oifname {{ "{iface}", "happ-xray" }} meta mark != {mark} ct mark != {mark} meta nfproto ipv4 meta l4proto {{ udp, tcp }} th dport 53 counter dnat ip to 127.0.0.59:536
        oifname {{ "{iface}", "happ-xray" }} meta mark != {mark} ct mark != {mark} meta nfproto ipv6 meta l4proto {{ udp, tcp }} th dport 53 counter dnat ip6 to [::1]:536
    }}
    chain happ_source {{
        type nat hook postrouting priority srcnat - 5; policy accept;
        oifname "lo" ip daddr 127.0.0.59 ct status dnat ct original proto-dst 53 meta l4proto {{ udp, tcp }} th dport 536 counter snat ip to 127.0.0.1
        oifname "lo" ip6 daddr ::1 ct status dnat ct original proto-dst 53 meta l4proto {{ udp, tcp }} th dport 536 counter snat ip6 to ::1
    }}
    chain happ_input {{
        type filter hook input priority filter - 7; policy accept;
        iifname "lo" ct status dnat ct original proto-dst 53 meta l4proto {{ udp, tcp }} th dport 536 return
        ip daddr 127.0.0.59 meta l4proto {{ udp, tcp }} th dport 536 counter drop
        ip6 daddr ::1 meta l4proto {{ udp, tcp }} th dport 536 counter drop
    }}
"#
        )
    } else {
        AUTO_UDP.replace("@direct@", mark)
    };
    // A VPN can add a host route to a DNS IP. Explicitly direct sockets
    // must still use the direct TLS listener, even if the kernel initially
    // selected that host route. Never classify native VPN traffic by IP.
    let adapter_priority = if happ { "mangle - 4" } else { "dstnat - 4" };
    format!(
        r#"table inet novpn_dns
delete table inet novpn_dns
table inet novpn_dns {{
    set uplink {{ type ifname; elements = {{ "{iface}" }}; }}
{split}    chain adapter_dns {{
        type nat hook output priority {adapter_priority}; policy accept;
        oifname @uplink meta nfproto ipv4 meta l4proto {{ udp, tcp }} th dport 53 counter dnat ip to 127.0.0.58:535
        oifname @uplink meta nfproto ipv6 meta l4proto {{ udp, tcp }} th dport 53 counter dnat ip6 to [::1]:535
        oifname != "lo" meta mark {mark} meta nfproto ipv4 meta l4proto {{ udp, tcp }} th dport 53 socket mark {mark} counter dnat ip to 127.0.0.58:535
        oifname != "lo" meta mark {mark} meta nfproto ipv6 meta l4proto {{ udp, tcp }} th dport 53 socket mark {mark} counter dnat ip6 to [::1]:535
    }}
    chain source_local {{
        type nat hook postrouting priority srcnat - 4; policy accept;
        oifname "lo" ip daddr 127.0.0.58 ct status dnat ct original proto-dst 53 meta l4proto {{ udp, tcp }} th dport 535 counter snat ip to 127.0.0.1
        oifname "lo" ip6 daddr ::1 ct status dnat ct original proto-dst 53 meta l4proto {{ udp, tcp }} th dport 535 counter snat ip6 to ::1
    }}
    chain adapter_input {{
        type filter hook input priority filter - 6; policy accept;
        iifname "lo" ct status dnat ct original proto-dst 53 meta l4proto {{ udp, tcp }} th dport 535 return
        ip daddr 127.0.0.58 meta l4proto {{ udp, tcp }} th dport 535 counter drop
        ip6 daddr ::1 meta l4proto {{ udp, tcp }} th dport 535 counter drop
    }}
}}
"#
    )
}

fn adapter_guard(iface: &str) -> String {
    format!(
        r#"    set uplink {{ type ifname; elements = {{ "{iface}" }}; }}
    chain adapter_fence {{
        type filter hook output priority filter + 40; policy accept;
        oifname @uplink meta l4proto {{ udp, tcp }} th dport 53 counter reject
    }}
"#
    )
}

/// This table survives DNS service restarts and loss of the redirect table.
/// The separate system-DNS slice clears both marks before this hook.
pub fn lockdown(mark: &str, adapter: Option<&str>, happ: bool) -> String {
    let mut extra = adapter.map(adapter_guard).unwrap_or_default();
    if happ {
        // A DNAT decision can outlive the previous policy on the same UDP
        // flow. An ordinary query must never enter the marked-only listener,
        // even during an adapter -> split transition or a split rule loss.
        // Reject stale tuples so the resolver can retry on a new socket.
        // On LOCAL_OUT the destination is already rewritten but the hook's
        // old output device can still be the original WAN. Match the tuple.
        // Also fence sockets marked at creation independently of packet
        // marks, even during the loss of the redirect table's intent chain.
        // NAT chains share a hook, whose priority can depend on registration
        // order. Validate the final destination after DNAT, including local
        // redirection by a third-party client. Never let a new TUN take DNS.
        let iface = adapter.expect("split requires adapter");
        // A late kernel reset can lack both the resolver socket and its
        // conntrack ID. Keep the exact, previously admitted tunnel tuple in
        // this independent table across replacement of the redirect rules.
        // The resolver supplies its dynamic UID only after binding the stubs.
        extra.push_str(&format!(r#"    set dns_outside {{ type iface_index; }}
    set dot_paths {{ type ipv4_addr . inet_service . ipv4_addr; flags dynamic,timeout; timeout 5m; gc-interval 30s; size 4096; }}
    chain dot_record {{
    }}
    chain dot_reset {{
        meta skuid 0-4294967294 return
        ip saddr . tcp sport . ip daddr @dot_paths counter drop
    }}
    chain dot_paths_post {{
        type filter hook postrouting priority mangle + 5; policy accept;
        tcp dport 853 meta iif 0 meta mark 0 meta oifkind {{ "tun", "amneziawg" }} jump dot_record
        tcp dport 853 meta iif 0 meta mark 0 tcp flags & rst == rst oifname @uplink jump dot_reset
    }}
    chain split_check {{
        type filter hook output priority filter - 11; policy accept;
        meta oif @dns_outside return
        meta l4proto {{ udp, tcp }} th dport 53 meta oifkind {{ "tun", "amneziawg" }} counter reject
        meta l4proto {{ udp, tcp }} ct direction original ct original proto-dst 53 oifname {{ "{iface}", "happ-xray" }} jump split_target
        meta l4proto {{ udp, tcp }} ct direction original ct original proto-dst 53 meta oifkind {{ "tun", "amneziawg" }} jump split_target
    }}
    chain split_target {{
        ct status dnat ip daddr 127.0.0.59 meta l4proto {{ udp, tcp }} th dport 536 return
        ct status dnat ip6 daddr ::1 meta l4proto {{ udp, tcp }} th dport 536 return
        ct status dnat ip daddr 127.0.0.58 meta mark {mark} meta l4proto {{ udp, tcp }} th dport 535 return
        ct status dnat ip6 daddr ::1 meta mark {mark} meta l4proto {{ udp, tcp }} th dport 535 return
        ct status dnat ip daddr 127.0.0.56 meta mark {mark} meta l4proto {{ udp, tcp }} th dport 53 return
        counter reject
    }}
    chain happ_fence {{
        type filter hook output priority filter + 40; policy accept;
        udp dport 535 ct status dnat ct original proto-dst 53 ct zone != 0x4e56 counter reject
        udp dport 536 ct status dnat ct original proto-dst 53 ct zone 0x4e56 counter reject
        oifname "happ-xray" meta l4proto {{ udp, tcp }} th dport 53 counter reject
        meta l4proto {{ udp, tcp }} th dport 536 ct status dnat ct original proto-dst 53 socket mark {mark} counter reject
        ct status dnat ct original proto-dst 53 ip daddr 127.0.0.58 meta mark != {mark} meta l4proto {{ udp, tcp }} th dport 535 counter reject
        ct status dnat ct original proto-dst 53 ip6 daddr ::1 meta mark != {mark} meta l4proto {{ udp, tcp }} th dport 535 counter reject
        ct status dnat ct original proto-dst 53 ip daddr 127.0.0.59 meta mark {mark} meta l4proto {{ udp, tcp }} th dport 536 counter reject
        ct status dnat ct original proto-dst 53 ip6 daddr ::1 meta mark {mark} meta l4proto {{ udp, tcp }} th dport 536 counter reject
    }}
"#));
    } else if adapter.is_some() {
        // A live TCP connection or a tuple left behind by a previous mode
        // must never send a VPN question to the direct or split listener.
        // Old TCP flows cannot be re-DNATed. Reset both our stale DNAT
        // targets and an established flow returning to the physical link
        // that would otherwise hit adapter_fence and wait for a timeout.
        // Never reset a native VPN query that is still in the tunnel.
        extra.push_str(&r#"    chain auto_fence {
        type filter hook output priority filter - 11; policy accept;
        tcp dport 53 oifname @uplink ct direction original ct state established counter reject with tcp reset
        meta l4proto { udp, tcp } th dport { 535, 536 } ct status dnat ct direction original ct original proto-dst 53 jump auto_target
    }
    chain auto_target {
        th dport 535 meta mark @direct@ socket mark @direct@ return
        th dport 535 ip daddr 127.0.0.58 oifname != @uplink goto stale_dns
        th dport 535 ip6 daddr ::1 oifname != @uplink goto stale_dns
        th dport 536 ip daddr 127.0.0.59 goto stale_dns
        th dport 536 ip6 daddr ::1 goto stale_dns
    }
    chain stale_dns {
        meta l4proto tcp counter reject with tcp reset
        counter reject
    }
"#.replace("@direct@",mark));
    }
    format!(
        r#"table inet novpn_dot
delete table inet novpn_dot
table inet novpn_dot {{
{extra}    chain local_dns {{
        oifname "lo" ip daddr 127.0.0.56 return
        counter reject
    }}
    chain protect {{
        type filter hook output priority filter - 10; policy accept;
        meta mark {mark} meta l4proto {{ udp, tcp }} th dport 53 jump local_dns
        ct mark {mark} meta l4proto {{ udp, tcp }} th dport 53 jump local_dns
    }}
}}
"#
    )
}
fn owned(lines: &str, pid: u32) -> bool {
    let needle = format!("pid={pid},");
    ["udp", "tcp"].iter().all(|kind| {
        lines
            .lines()
            .any(|l| l.split_whitespace().next() == Some(*kind) && l.contains(&needle))
    })
}
// Used by the health check. Keep its expected rule count beside the
// generator and test the rendered chain for every supported mode.
pub(crate) fn guard_count(secure: bool, happ: bool) -> usize {
    if happ {
        7
    } else if secure {
        4
    } else {
        0
    }
}

fn script(mark: &str, iface: &str, uid: u32, secure: bool, happ: bool) -> String {
    let addr = if secure { "127.0.0.56" } else { "127.0.0.55" };
    // A previous UDP client on 127.0.0.53 can leave a NAT mapping
    // behind. Isolate attempts from system DNS and from the other
    // encryption mode. Return packets must use the same local zone.
    let (zone, local) = if secure {
        ("0x4e55", "{ 127.0.0.53, 127.0.0.56, 127.0.0.57 }")
    } else {
        ("0x4e54", "{ 127.0.0.53, 127.0.0.55 }")
    };
    let sources = if secure {
        "{ 127.0.0.53, 127.0.0.57 }"
    } else {
        "127.0.0.53"
    };
    // The security-filtered pair is permitted only for encrypted upstreams.
    let tls_peers = crate::route_guard::TLS_PEERS;
    let extra = if happ {
        // Marked TLS may leave only via the direct device. Only the
        // unmarked TLS socket bound to the selected, validated tunnel can use it.
        // Set the final DoT port (identity DNAT) before sing-box auto_redirect.
        // Otherwise it replaces even SO_BINDTODEVICE connections with its
        // transparent local TCP proxy. No application or client rule is edited.
        // On teardown a kernel-generated RST may have no socket/owner and
        // follow the WAN default. Remember only our own DoT connection IDs
        // to fence those packets too. Never change another process's mark.
        format!(
            r#"    set dns_encrypted {{ type iface_index; }}
    set dot_tunnels {{ typeof ct id; flags dynamic,timeout; timeout 5m; gc-interval 30s; size 4096; }}
    chain dot_pin {{
        type nat hook output priority mangle - 6; policy accept;
        meta skuid {uid} ip daddr {{ {tls_peers} }} tcp dport 853 counter dnat to :853
    }}
    chain dot_guard {{
        type filter hook output priority filter - 9; policy accept;
        meta skuid {uid} meta l4proto {{ udp, tcp }} th dport 53 counter reject
        meta skuid {uid} tcp dport != 853 ct direction original ct original proto-dst 853 counter reject
        meta skuid {uid} tcp dport 853 ip daddr != {{ {tls_peers} }} counter reject
        meta skuid {uid} tcp dport 853 meta mark {mark} oifname "{iface}" ct mark set meta mark counter return
        meta skuid {uid} tcp dport 853 meta mark 0 oifname "happ-xray" meta oifkind "tun" ct id != 0 update @dot_tunnels {{ ct id }} counter return
        meta skuid {uid} tcp dport 853 meta mark 0 meta oif @dns_encrypted meta oifkind {{ "tun", "amneziawg" }} ct id != 0 update @dot_tunnels {{ ct id }} counter return
        meta skuid {uid} tcp dport 853 counter reject
    }}
    chain dot_last {{
        type filter hook postrouting priority srcnat + 5; policy accept;
        tcp dport 853 ct direction original ct id @dot_tunnels jump dot_exit
    }}
    chain dot_exit {{
        meta mark 0 oifname "happ-xray" meta oifkind "tun" return
        meta mark 0 meta oif @dns_encrypted meta oifkind {{ "tun", "amneziawg" }} return
        counter drop
    }}
"#
        )
    } else if secure {
        // Do not rely on a live socket for the final control packets.
        // Persist it on this connection only. The existing route chain
        // restores it even while the local DNS service is being replaced.
        format!(
            r#"    chain dot_guard {{
        type filter hook output priority filter - 9; policy accept;
        meta skuid {uid} tcp dport 853 oifname != "{iface}" counter reject
        meta skuid {uid} tcp dport 853 ip daddr != {{ {tls_peers} }} counter reject
        meta skuid {uid} meta l4proto {{ udp, tcp }} th dport 53 counter reject
        meta skuid {uid} meta mark {mark} ip daddr {{ {tls_peers} }} tcp dport 853 oifname "{iface}" ct mark set meta mark
    }}
"#
        )
    } else {
        String::new()
    };
    // Register the first NAT chain after NoVPN's own policy, ahead of
    // both the UDP route and DNS capture hooks used by auto_redirect.
    let intercept_priority = if happ { "mangle - 7" } else { "dstnat - 5" };
    format!(
        r#"table ip novpn_dns
delete table ip novpn_dns
table ip novpn_dns {{
    chain local_zone {{
        type filter hook output priority raw - 2; policy accept;
        udp dport 53 oifname "lo" ip daddr {local} meta mark {mark} ct zone set {zone}
        udp sport 53 oifname "lo" ip saddr {addr} ct zone set {zone}
    }}
    chain intercept {{
        type nat hook output priority {intercept_priority}; policy accept;
        meta mark {mark} ct mark {mark} ip daddr {sources} udp dport 53 ct zone {zone} counter dnat to {addr}:53
        meta mark {mark} ct mark {mark} ip daddr {sources} tcp dport 53 counter dnat to {addr}:53
    }}
    chain guard {{
        type filter hook output priority filter; policy accept;
        meta skuid {uid} ip daddr {{ 1.1.1.1, 1.0.0.1 }} meta l4proto {{ udp, tcp }} th dport 53 oifname != "{iface}" counter reject
        meta skuid {uid} ip daddr {{ 1.1.1.1, 1.0.0.1 }} udp dport 53 oifname "{iface}" counter
        meta skuid {uid} ip daddr {{ 1.1.1.1, 1.0.0.1 }} tcp dport 53 oifname "{iface}" counter
    }}
{extra}    chain local_only {{
        type filter hook input priority filter - 5; policy accept;
        ip daddr {addr} meta l4proto {{ udp, tcp }} th dport 53 iifname != "lo" drop
        ip daddr {addr} udp dport 53 ct zone != {zone} drop
        ip daddr {addr} meta l4proto {{ udp, tcp }} th dport 53 ct mark != {mark} drop
    }}
}}
"#
    )
}
pub const SWITCH: &str = "/run/novpn/dns-switch.lock";

fn bind_tracker(uid: u32) -> String {
    let peers = crate::route_guard::TLS_PEERS;
    format!(
        "flush chain inet novpn_dot dot_record\n\
         add rule inet novpn_dot dot_record meta skuid {uid} ip daddr {{ {peers} }} update @dot_paths {{ ip saddr . tcp sport . ip daddr }} return\n"
    )
}

/// On a planned adapter handover the old table stays in force until the
/// complete replacement is committed. A closed local listener may temporarily
/// reject a lookup, but the request must not reach the shared DNS stub.
/// A kernel lock disappears even if the worker is killed mid-restart.
pub fn stopped() -> io::Result<()> {
    root()?;
    match fs::File::open(SWITCH) {
        Ok(file) => match file.try_lock_shared() {
            Err(fs::TryLockError::WouldBlock) => return Ok(()),
            Err(fs::TryLockError::Error(e)) => return Err(e),
            Ok(()) => (),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    if env::var("SERVICE_RESULT").is_ok_and(|s| s != "success")
        && Path::new(config::POLICY).is_file()
    {
        // Keep the rejection fence even if the resolver has crashed. No
        // new adapter traffic may reach an unowned listener.
        return Client::default().send("destroy table inet novpn_dns\n");
    }
    Client::default().send("destroy table ip novpn_dns\ndestroy table inet novpn_dns\n")
}

pub fn run() -> io::Result<()> {
    root()?;
    let cfg = Config::load()?;
    let mut device = read(UPLINK)?;
    if device.is_empty() {
        device.clone_from(&cfg.iface)
    }
    if !config::physical(&device) {
        return Err(invalid());
    }
    let pid = env::var("MAINPID")
        .ok()
        .and_then(|s| id(&s))
        .ok_or_else(invalid)?;
    let owner = || -> io::Result<u32> {
        fs::read_to_string(format!("/proc/{pid}/status"))?
            .lines()
            .find_map(|s| {
                s.strip_prefix("Uid:")?
                    .split_whitespace()
                    .next()
                    .and_then(id)
            })
            .ok_or_else(invalid)
    };
    let filter = if cfg.dns_tls {
        "src 127.0.0.56 and sport = :53"
    } else {
        "src 127.0.0.55 and sport = :53"
    };
    let owned_pair = |query: &str| -> io::Result<bool> {
        let ports = Command::new("/usr/bin/ss")
            .args(["-Hlnutp", query])
            .output()?;
        Ok(ports.status.success() && owned(&String::from_utf8_lossy(&ports.stdout), pid))
    };
    let adapter = cfg.dns_policy.adapter;
    let happ = cfg.dns_policy.happ;
    for _ in 0..40 {
        if owned_pair(filter)?
            && (!adapter
                || (owned_pair("src 127.0.0.58 and sport = :535")?
                    && owned_pair("src [::1] and sport = :535")?))
            && (!happ
                || (owned_pair("src 127.0.0.59 and sport = :536")?
                    && owned_pair("src [::1] and sport = :536")?))
        {
            let uid = owner()?;
            let mut rules = script(&cfg.mark_text, &device, uid, cfg.dns_tls, happ);
            if adapter {
                rules.push_str(&adapter_rules(&device, happ, &cfg.mark_text));
            } else {
                rules.push_str("destroy table inet novpn_dns\n");
            }
            if happ {
                rules.push_str(&bind_tracker(uid));
                // If discovery failed, install no additional trusted indices.
                // The worker still requires a valid registry for ordinary DNS.
                let entries = dns_tunnels::load().unwrap_or_default();
                for (family, table, name) in SETS {
                    rules.push_str(&update(family, table, name, &members(name, &entries)));
                }
            }
            return Client::default().send(&rules);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(io::Error::other("NoVPN DNS listeners not ready"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn indices_for_up_links_are_scoped_and_never_ambiguous() {
        use crate::dns_tunnels::{Device, Driver, Name};
        let entry = |index, name: &str, client, up| Entry {
            device: Device {
                index,
                name: Name::parse(name).unwrap(),
                driver: Driver::Tun,
                up,
            },
            client,
        };
        let a = entry(3, "c11", TunnelClient::Sing, true);
        let b = entry(6, "awg_0", TunnelClient::AwgGo, true);
        let unknown = entry(10, "x0", TunnelClient::Unknown, true);
        let foreign = entry(19, "tailscale0", TunnelClient::Other, true);
        let down = entry(22, "tun1", TunnelClient::Sing, false);
        assert_eq!(members("dns_encrypted", &[a, foreign, down]), [3]);
        assert_eq!(
            members("dns_watched", &[b, unknown, foreign, down]),
            [6, 10]
        );
        assert_eq!(members("dns_outside", &[a, b, foreign]), [19]);
        assert!(members("dns_encrypted", &[a, b]).is_empty());
        assert!(members("dns_encrypted", &[a, unknown]).is_empty());
        assert!(!update("ip", "novpn_dns", "dns_encrypted", &[]).contains("add element"));
        let rules = script("0x2024", "en0", 42, true, true);
        assert!(rules.contains(
            "meta skuid 42 ip daddr { 1.1.1.1, 1.0.0.1, 1.1.1.2, 1.0.0.2 } tcp dport 853 counter dnat to :853"
        ));
        assert!(rules.contains("ct id @dot_tunnels jump dot_exit"));
        for inactive in [
            script("0x2024", "en0", 42, true, false),
            script("0x2024", "en0", 42, false, false),
        ] {
            assert!(!inactive.contains("dot_pin") && !inactive.contains("dot_tunnels"));
        }
    }
    #[test]
    fn tunnel_resets_only_match_recorded_ownerless_packets_on_the_wan() {
        let split = lockdown("0x2024", Some("en0"), true);
        assert!(split.contains("tcp dport 853 meta iif 0 meta mark 0 meta oifkind { \"tun\", \"amneziawg\" } jump dot_record"));
        assert!(split.contains("tcp dport 853 meta iif 0 meta mark 0 tcp flags & rst == rst oifname @uplink jump dot_reset"));
        assert!(split.contains("meta skuid 0-4294967294 return\n        ip saddr . tcp sport . ip daddr @dot_paths counter drop"));
        assert!(split.contains("timeout 5m; gc-interval 30s; size 4096"));
        let record = bind_tracker(42);
        assert!(record.starts_with("flush chain inet novpn_dot dot_record\n"));
        assert!(record.contains("meta skuid 42 ip daddr { 1.1.1.1, 1.0.0.1, 1.1.1.2, 1.0.0.2 } update @dot_paths { ip saddr . tcp sport . ip daddr }"));
        assert!(!record.contains("flush set"));
        for dev in [Some("en0"), None] {
            let rules = lockdown("0x2024", dev, false);
            assert!(!rules.contains("dot_record") && !rules.contains("dot_paths"));
        }
    }
    #[test]
    fn happ_rules_are_opt_in_and_keep_the_marked_stub_private() {
        let c=Config::parse("NOVPN_IFACE=eth0\nNOVPN_HAPP_DNS=1\nNOVPN_ADAPTER_DNS_TLS=1\nNOVPN_HAPP_DIRECT_DNS=\"ru full:one.org\"").unwrap();
        let tpl = template(&c, "eth0");
        assert!(tpl.contains("# direct full:one.org") && tpl.contains("# novpn-happ-dot-v1"));
        assert!(!tpl.contains("server="));
        let rules = adapter_rules("eth0", true, "0x2024");
        assert_eq!(
            rules
                .matches("meta mark != 0x2024 ct mark != 0x2024")
                .count(),
            4
        );
        assert!(rules.contains("127.0.0.59:536") && rules.contains("[::1]:536"));
        assert!(rules.contains("meta mark 0x2024 ct id != 0 update @dns_intent"));
        assert!(rules.contains("ct id @dns_intent meta mark set 0x2024"));
        assert!(rules.contains("priority mangle - 8") && rules.contains("priority mangle + 1"));
        assert!(!adapter_rules("eth0", false, "0x2024").contains("dns_intent"));
        let fence = lockdown("0x2024", Some("eth0"), true);
        assert!(fence.contains("happ_fence"));
        assert_eq!(fence.matches("dport 535 counter reject").count(), 2);
        assert_eq!(fence.matches("dport 536 counter reject").count(), 2);
        assert!(!adapter_rules("eth0", false, "0x2024").contains("happ"));
        assert!(script("0x2024", "eth0", 40, true, true).contains("oifkind \"tun\""));
    }
    #[test]
    fn both_transports_same_process() {
        assert!(!owned("tcp x pid=89,\nudp y pid=890,", 89));
        assert!(owned("tcp x pid=89,\nudp y pid=89,", 89));
        let s = script("0x2024", "en0", 50, false, false);
        assert!(s.contains("meta skuid 50") && s.contains("meta mark 0x2024 ct mark 0x2024"));
    }
    #[test]
    fn only_selected_device_port_53_is_translated() {
        let s = adapter_rules("eth0", false, "0x2024");
        assert!(s.contains("elements = { \"eth0\" }"));
        assert_eq!(s.matches("th dport 53 counter dnat").count(), 2);
        assert!(s.contains("dnat ip to 127.0.0.58:535"));
        assert!(s.contains("dnat ip6 to [::1]:535"));
        assert_eq!(s.matches("ct original proto-dst 53").count(), 3);
        assert!(!s.contains("skuid") && !s.contains("skgid") && !s.contains("hook forward"));
        assert!(lockdown("0x2024", Some("eth0"), false).contains("adapter_fence"));
        assert!(!lockdown("0x2024", None, false).contains("adapter_fence"));
        assert!(secure_template("eth0", "0x2024", true).contains("# novpn-adapter-dot-v1"));
    }
    #[test]
    fn automatic_dns_only_splits_adapter_udp_tracking() {
        let config = Config::parse(
            "NOVPN_IFACE=eth0\nNOVPN_ADAPTER_DNS_TLS=1\nNOVPN_HAPP_DNS=0\nNOVPN_HAPP_DIRECT_DNS=\"ru vk.com\"",
        )
        .unwrap();
        let tpl = template(&config, "eth0");
        assert!(tpl.contains("novpn-adapter-dot-v1"));
        assert!(!tpl.contains("novpn-happ-dot") && !tpl.contains("# direct"));
        let auto = adapter_rules("eth0", false, "0x2024");
        assert!(auto.contains("hook output priority raw - 1"));
        assert!(auto.contains("udp dport 53 oifname @uplink ct zone set"));
        assert_eq!(auto.matches("ct zone set 0x4e56").count(), 4);
        assert!(auto.contains("meta mark 0x2024 socket mark 0x2024 ct zone set"));
        assert!(auto.contains("socket mark 0x2024 counter dnat ip to 127.0.0.58:535"));
        assert!(!auto.contains("@direct@"));
        assert_eq!(auto.matches("udp sport 535 oifname \"lo\"").count(), 2);
        for hook in ["hook prerouting", "hook forward", "mark set", "dns_watched"] {
            assert!(!auto.contains(hook));
        }
        assert!(!auto.contains("split_reply") && !auto.contains("split_udp"));
        let guard = lockdown("0x2024", Some("eth0"), false);
        assert!(guard.contains("chain auto_fence"));
        assert_eq!(
            guard.matches("oifname != @uplink goto stale_dns").count(),
            2
        );
        assert!(guard.contains("ct original proto-dst 53 jump auto_target"));
        assert_eq!(guard.matches("reject with tcp reset").count(), 2);
        assert!(!guard.contains("oifkind") && !guard.contains("happ"));
        assert!(!lockdown("0x2024", None, false).contains("auto_fence"));
        assert!(!lockdown("0x2024", Some("eth0"), true).contains("auto_fence"));
    }

    #[test]
    fn split_udp_separates_reused_tuples_before_restoring_connection_marks() {
        let split = adapter_rules("eth0", true, "0x8765");
        assert_eq!(split.matches("ct zone set 0x4e56").count(), 3);
        assert!(split.contains("oifname != \"lo\" meta mark 0x8765 ct zone set 0x4e56"));
        assert!(split.contains("meta mark 0x8765 ct zone != 0x4e56 counter reject"));
        assert!(split.contains("hook output priority mangle - 11"));
        assert_eq!(split.matches("ct mark set 0").count(), 2);
        for family in ["ip saddr 127.0.0.59", "ip6 saddr ::1"] {
            assert!(split.contains(&format!("udp dport 53 meta mark 0 socket mark 0 ct direction original ct status dnat ct reply proto-src 536 ct reply {family} ct mark 0x8765 counter ct mark set 0")));
        }
        let guard = lockdown("0x8765", Some("eth0"), true);
        assert!(guard.contains("udp dport 535 ct status dnat ct original proto-dst 53 ct zone != 0x4e56 counter reject"));
        assert!(guard.contains(
            "udp dport 536 ct status dnat ct original proto-dst 53 ct zone 0x4e56 counter reject"
        ));
        assert!(!split.contains("auto_udp") && !split.contains("hook forward"));
    }

    #[test]
    fn private_udp_does_not_inherit_the_last_resolver_or_system_mapping() {
        for (secure, addr, zone) in [
            (false, "127.0.0.55", "0x4e54"),
            (true, "127.0.0.56", "0x4e55"),
        ] {
            for split in [false, true] {
                let src = script("0x9876", "eth0", 50, secure, split);
                assert!(src.contains("type filter hook output priority raw - 2"));
                assert_eq!(src.matches(&format!("ct zone set {zone}")).count(), 2);
                assert!(src.contains(&format!("meta mark 0x9876 ct zone set {zone}")));
                assert!(src.contains(&format!(
                    "udp sport 53 oifname \"lo\" ip saddr {addr} ct zone set {zone}"
                )));
                assert!(src.contains(&format!(
                    "udp dport 53 ct zone {zone} counter dnat to {addr}:53"
                )));
                assert!(src.contains(&format!(
                    "ip daddr {addr} udp dport 53 ct zone != {zone} drop"
                )));
            }
        }
    }
    #[test]
    fn filtered_peers_are_tls_only_and_rule_counts_match_health_checks() {
        for (secure, happ) in [(false, false), (true, false), (true, true)] {
            let rules = script("0x2024", "eth0", 50, secure, happ);
            let count = rules
                .split_once("chain dot_guard {")
                .map_or(0, |(_, tail)| {
                    let (chain, _) = tail.split_once("\n    }").unwrap();
                    chain
                        .lines()
                        .filter(|s| s.trim().starts_with("meta skuid "))
                        .count()
                });
            assert_eq!(count, guard_count(secure, happ));
            for ip in ["1.1.1.2", "1.0.0.2"] {
                assert_eq!(rules.contains(ip), secure);
                for line in rules.lines().filter(|s| s.contains(ip)) {
                    assert!(line.contains("tcp dport 853"), "{line}");
                }
            }
        }
    }

    #[test]
    fn secure_dns_has_no_plain_or_system_fallback() {
        let text = secure_template("eth0", "0x2024", false);
        assert!(text.contains("no-resolv") && !text.contains("server="));
        let script = script("0x2024", "eth0", 50, true, false);
        assert!(script.contains("dnat to 127.0.0.56:53") && !script.contains("127.0.0.55"));
        assert!(script.contains("tcp dport 853 oifname != \"eth0\" counter reject"));
        assert!(script.contains("meta skuid 50 meta mark 0x2024 ip daddr { 1.1.1.1, 1.0.0.1, 1.1.1.2, 1.0.0.2 } tcp dport 853 oifname \"eth0\" ct mark set meta mark"));
        assert!(lockdown("0x2024", None, false).contains("ct mark 0x2024 meta l4proto"));
    }
}
