//! Per-mode byte counters read on demand. No sampling loop while the UI is closed.
use super::*;
use std::os::unix::{fs::PermissionsExt, net::UnixListener};

fn counter(raw: &str, name: &str) -> Result<[u64; 2]> {
    let body = raw
        .split_once(&format!("counter {name} {{"))
        .and_then(|(_, s)| s.split_once('}'))
        .map(|(body, _)| body)
        .ok_or_else(|| io::Error::other("Нет счётчика"))?;
    let value = |field: &str| {
        body.split_once(field)
            .and_then(|(_, v)| v.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| io::Error::other("Нет значения счётчика"))
    };
    Ok([value("packets ")?, value("bytes ")?])
}
pub(super) fn bytes(raw: &str, name: &str) -> Result<u64> {
    Ok(counter(raw, name)?[1])
}

// Both desktop modes publish disjoint (packet, byte) pairs in this order:
// dropped Steam SSDP, SSDP passed to the VPN, all other filter drops.
pub(super) type Protection = [[u64; 2]; 3];
pub(super) fn breakdown([total, stopped, vpn]: Protection) -> Option<Protection> {
    let other = [
        total[0].checked_sub(stopped[0])?,
        total[1].checked_sub(stopped[1])?,
    ];
    let result = [stopped, vpn, other];
    // A counter reset or a non-atomic read can make a subset inconsistent.
    // Hide that sample rather than fabricating a zero or wrapping a u64.
    result
        .iter()
        .all(|&[n, b]| (n == 0) == (b == 0) && b >= n)
        .then_some(result)
}
fn header(raw: &str, wan: &str, vpn: &str) -> String {
    let counters = ["blocked", "ssdp_blocked", "ssdp_vpn"].map(|name| counter(raw, name).ok());
    if let [Some(a), Some(b), Some(c)] = counters
        && let Some([[x, y], [p, q], [r, s]]) = breakdown([a, b, c])
    {
        return format!("v2 {wan} {vpn} {x} {y} {p} {q} {r} {s}\n");
    }
    // The existing throughput rows are independent of these counters.
    format!("v1 {wan} {vpn}\n")
}
fn snapshot(base: &str, wan: &str, vpn: &str) -> Result<String> {
    use std::fmt::Write;
    let raw =
        out(Command::new("/usr/bin/nft").args(["list", "counters", "table", "ip", "joy_steam"]))?;
    let mut reply = header(&raw, wan, vpn);
    for (group, direct, tunnel) in [
        ("client", "cdn", "client_vpn"),
        ("auto", "game", "auto_vpn"),
        ("direct", "direct", ""),
        ("vpn", "", "forced_vpn"),
    ] {
        let pair = |prefix: &str| -> Result<(u64, u64)> {
            if prefix.is_empty() {
                return Ok((0, 0));
            }
            Ok((
                bytes(&raw, &format!("{prefix}_rx"))?,
                bytes(&raw, &format!("{prefix}_tx"))?,
            ))
        };
        let (rx, tx) = pair(direct)?;
        let (vrx, vtx) = pair(tunnel)?;
        let ino = fs::metadata(format!("/sys/fs/cgroup/{base}/{group}"))?.ino();
        writeln!(&mut reply, "{group} {ino} {rx} {tx} {vrx} {vtx}").unwrap();
    }
    Ok(reply)
}

pub fn serve() -> Result<()> {
    let b = base(&group()?)?.to_owned();
    let dir = PathBuf::from(var("RUNTIME_DIRECTORY")?);
    let st = dir.symlink_metadata()?;
    check(
        st.is_dir() && st.uid() == uid()? && st.mode() & 0o077 == 0,
        "Нужен закрытый каталог",
    )?;
    let path = dir.join("routes.sock");
    let listener = UnixListener::bind(&path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    let (wan, vpn) = (var("JOY_WAN")?, var("JOY_VPN")?);
    check(iface(&wan) && iface(&vpn) && wan != vpn, "Интерфейсы")?;
    thread::spawn(move || {
        let mut last = None;
        let mut cache = String::new();
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            if last.is_none_or(|t: Instant| t.elapsed() > Duration::from_millis(150)) {
                cache = snapshot(&b, &wan, &vpn).unwrap_or_default();
                last = Some(Instant::now());
            }
            if stream
                .set_write_timeout(Some(Duration::from_millis(150)))
                .is_ok()
            {
                let _ = stream.write_all(cache.as_bytes());
            }
        }
    });
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovery_is_exclusive_and_reset_safe() {
        let seen = [[18, 3528], [24, 4704], [0, 0]];
        assert_eq!(breakdown([[18, 3528], seen[0], seen[1]]), Some(seen));
        assert_eq!(
            breakdown([[22, 4312], seen[0], seen[1]]),
            Some([seen[0], seen[1], [4, 784]])
        );
        for total in [[0, 0], [17, 3528], [19, 3000], [18, 3529], [19, 3528]] {
            assert!(breakdown([total, seen[0], seen[1]]).is_none());
        }
        assert_eq!(breakdown([[0, 0]; 3]), Some([[0, 0]; 3]));
        assert_eq!(breakdown([[u64::MAX, u64::MAX]; 3]).unwrap()[2], [0, 0]);
    }
    #[test]
    fn session_header_legacy_and_discovery() {
        let counts = "counter blocked { packets 22 bytes 4312 } counter ssdp_blocked { packets 18 bytes 3528 } counter ssdp_vpn { packets 24 bytes 4704 }";
        assert_eq!(
            header(counts, "wan", "tun"),
            "v2 wan tun 18 3528 24 4704 4 784\n"
        );
        for bad in [
            counts.replace("ssdp_vpn", "other"),
            counts.replace("4312", "2000"),
            String::new(),
        ] {
            assert_eq!(header(&bad, "wan", "tun"), "v1 wan tun\n");
        }
    }
    #[test]
    fn bounded_fields() {
        let raw = "counter direct_tx { packets 2 } counter direct_rx { packets 4 bytes 600 }";
        assert!(bytes(raw, "direct_tx").is_err());
        assert_eq!(bytes(raw, "direct_rx").unwrap(), 600);
        assert!(bytes(raw, "rx").is_err());
    }
}
