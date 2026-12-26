//! Wait until both stub listeners belong to dnsmasq's own process.
use crate::{
    assignments::id,
    config::{self, Config, UPLINK},
    invalid,
    nft::Client,
    read,
    support::root,
};
use std::{env, fs, io, path::Path, process::Command, time::Duration};
fn owned(lines: &str, pid: u32) -> bool {
    let needle = format!("pid={pid},");
    ["udp", "tcp"].iter().all(|kind| {
        lines
            .lines()
            .any(|l| l.split_whitespace().next() == Some(*kind) && l.contains(&needle))
    })
}
fn script(mark: &str, iface: &str, uid: u32) -> String {
    format!(
        r#"table ip novpn_dns
delete table ip novpn_dns
table ip novpn_dns {{
    chain intercept {{
        type nat hook output priority dstnat - 5; policy accept;
        meta mark {mark} ct mark {mark} ip daddr 127.0.0.53 udp dport 53 counter dnat to 127.0.0.55:53
        meta mark {mark} ct mark {mark} ip daddr 127.0.0.53 tcp dport 53 counter dnat to 127.0.0.55:53
    }}
    chain guard {{
        type filter hook output priority filter; policy accept;
        meta skuid {uid} ip daddr {{ 1.1.1.1, 1.0.0.1 }} meta l4proto {{ udp, tcp }} th dport 53 oifname != "{iface}" counter reject
        meta skuid {uid} ip daddr {{ 1.1.1.1, 1.0.0.1 }} udp dport 53 oifname "{iface}" counter
        meta skuid {uid} ip daddr {{ 1.1.1.1, 1.0.0.1 }} tcp dport 53 oifname "{iface}" counter
    }}
    chain local_only {{
        type filter hook input priority filter - 5; policy accept;
        ip daddr 127.0.0.55 meta l4proto {{ udp, tcp }} th dport 53 iifname != "lo" drop
        ip daddr 127.0.0.55 meta l4proto {{ udp, tcp }} th dport 53 ct mark != {mark} drop
    }}
}}
"#
    )
}
pub const SWITCH: &str = "/run/novpn/dns-switch.lock";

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
        return Ok(());
    }
    Client::default().send("destroy table ip novpn_dns\n")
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
    for _ in 0..40 {
        let ports = Command::new("/usr/bin/ss")
            .args(["-Hlnutp", "src 127.0.0.55 and sport = :53"])
            .output()?;
        if ports.status.success() && owned(&String::from_utf8_lossy(&ports.stdout), pid) {
            return Client::default().send(&script(&cfg.mark_text, &device, owner()?));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(io::Error::other("NoVPN DNS listeners not ready"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_transports_same_process() {
        assert!(!owned("tcp x pid=89,\nudp y pid=890,", 89));
        assert!(owned("tcp x pid=89,\nudp y pid=89,", 89));
        let s = script("0x2024", "en0", 50);
        assert!(s.contains("meta skuid 50") && s.contains("meta mark 0x2024 ct mark 0x2024"));
    }
}
