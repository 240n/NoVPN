//! Optional local evidence for a split tunnel. Observe only established TCP
//! sockets for the one already validated destination. No process names,
//! addresses or ephemeral ports are included in the report. An additional
//! socket on the WAN is a clue, never proof that two flows are related.
use crate::measure::{tunnel, Network};
use std::io::Read;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Evidence {
    Tunnel,
    Parallel,
}

pub struct Snapshot {
    peer: Ipv4Addr,
    dev: String,
    clear: bool,
}

impl Snapshot {
    pub fn before(net: &Network, dev: &str, peer: Ipv4Addr, deadline: Instant) -> Option<Self> {
        if net.mode.marked() || dev == net.wan || !tunnel(dev) {
            return None;
        }
        let clear = !net.wan.is_empty() && active(peer, &net.wan, deadline) == Some(false);
        Some(Self {
            peer,
            dev: dev.to_owned(),
            clear,
        })
    }

    pub fn after(
        self,
        net: &Network,
        measured: Option<&str>,
        deadline: Instant,
    ) -> Option<Evidence> {
        if measured != Some(&self.dev) {
            return None;
        }
        if self.clear && active(self.peer, &net.wan, deadline) == Some(true) {
            Some(Evidence::Parallel)
        } else {
            Some(Evidence::Tunnel)
        }
    }
}

// Requiring a device-bound physical endpoint is intentionally conservative.
// An unbound socket, stale snapshot or missing tool yields no evidence.
fn matches_endpoint(text: &str, peer: Ipv4Addr, wan: &str) -> Option<bool> {
    let dst = format!("{peer}:443");
    let mut matched = false;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let local = fields.nth(2)?;
        if fields.next()? != dst {
            return None;
        }
        let (addr, port) = local.rsplit_once(':')?;
        port.parse::<u16>().ok()?;
        let (addr, dev) = addr.split_once('%').unwrap_or((addr, ""));
        addr.parse::<Ipv4Addr>().ok()?;
        matched |= !wan.is_empty() && dev == wan;
    }
    Some(matched)
}

fn active(peer: Ipv4Addr, wan: &str, deadline: Instant) -> Option<bool> {
    if deadline.saturating_duration_since(Instant::now()) < Duration::from_millis(300) {
        return None;
    }
    // No shell and no untrusted host text. 'ss' filters in the kernel.
    let mut child = Command::new("/usr/bin/ss")
        .args([
            "-4",
            "-H",
            "-n",
            "-t",
            "state",
            "established",
            "dst",
            &peer.to_string(),
            "and",
            "dport",
            "=",
            ":443",
        ])
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    // Do not block on a busy machine or a very large socket table. The pipe
    // may fill before exit, in which case we simply discard this observation.
    let until = Instant::now() + Duration::from_millis(130);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(2)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut text = String::new();
    child
        .stdout
        .take()?
        .take(8193)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 8192 {
        return None;
    }
    matches_endpoint(&text, peer, wan)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_bound_socket_to_the_same_peer_is_a_clue() {
        let test = |s| matches_endpoint(s, Ipv4Addr::new(192, 0, 2, 7), "lan0");
        assert_eq!(test(""), Some(false));
        assert_eq!(test("0  0  10.1.1.2:5555  192.0.2.7:443\n"), Some(false));
        assert_eq!(test("0 0 10.1.1.2%lan01:123 192.0.2.7:443"), Some(false));
        assert_eq!(test("0 0 10.1.1.2%lan0:123 192.0.2.7:443"), Some(true));
        assert_eq!(test("0 0 10.1.1.2%lan0:123 192.0.2.8:443"), None);
        assert_eq!(test("0 0 10.1.1.2%lan0:123 192.0.2.7:80"), None);
        assert_eq!(test("garbage"), None);
    }
}
