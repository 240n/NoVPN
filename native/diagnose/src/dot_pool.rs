//! Only the encrypted resolver can use Cloudflare's malware-filtering
//! endpoints. Steam's tunnel resolver and ordinary port 53 keep their
//! two standard IPs. No hostname bootstrap, polling or background timer.
use crate::cloudflare::{Pool, SERVERS as STANDARD};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub(crate) const SERVERS: [Ipv4Addr; 4] = [
    STANDARD[0],
    STANDARD[1],
    Ipv4Addr::new(1, 1, 1, 2),
    Ipv4Addr::new(1, 0, 0, 2),
];

pub(crate) fn tls_name(ip: Ipv4Addr) -> Option<&'static str> {
    match SERVERS.iter().position(|&s| s == ip)? {
        0 | 1 => Some("one.one.one.one"),
        2 | 3 => Some("security.cloudflare-dns.com"),
        _ => None,
    }
}

pub(super) struct Upstreams<K> {
    ordinary: Pool<K>,
    security: Pool<K>,
}
impl<K: Copy + Eq> Upstreams<K> {
    pub(super) const fn new() -> Self {
        Self {
            ordinary: Pool::new(),
            security: Pool::new(),
        }
    }

    // When either failure expires, retry the ordinary policy on demand,
    // even if a healthy filtered stream is still available for reuse.
    pub(super) fn may_reuse(&self, key: K, slot: usize, now: Instant) -> bool {
        slot < STANDARD.len() || self.ordinary.preference(key, now).1
    }

    pub(super) fn order(&self, key: K, now: Instant, defer: Option<usize>) -> [usize; 4] {
        let (mut normal, unavailable) = self.ordinary.preference(key, now);
        let (reserve, reserve_down) = self.security.preference(key, now);
        let mut backup = STANDARD.len() + reserve;
        // A silent cached stream must not spend the remaining time on
        // the same peer first. A normal idle close does not get deferred.
        if defer == Some(normal) {
            normal ^= 1;
        }
        if defer == Some(backup) {
            backup ^= 1;
        }
        if unavailable && !reserve_down {
            [backup, backup ^ 1, normal, normal ^ 1]
        } else {
            [normal, normal ^ 1, backup, backup ^ 1]
        }
    }

    pub(super) fn observe(&self, key: K, slot: usize, began: Instant, ok: bool) {
        if slot < STANDARD.len() {
            self.ordinary.observe(key, slot, began, ok);
        } else {
            self.security.observe(key, slot - STANDARD.len(), began, ok);
        }
    }
}

/// Each query still has one absolute deadline, including queueing and
/// a reused stream. Reserve time for unanswered peers without extending it.
pub(crate) fn until(now: Instant, end: Instant, cap: Duration, remaining: usize) -> Instant {
    let left = end.saturating_duration_since(now);
    let slice = (left / remaining as u32).min(Duration::from_millis(525));
    end.min(now + cap).min(end - slice * (remaining - 1) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_targets_have_distinct_certificate_names() {
        assert_eq!(STANDARD.map(|ip| ip.to_string()), ["1.1.1.1", "1.0.0.1"]);
        assert_eq!(
            SERVERS.map(|ip| ip.to_string()),
            ["1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2"]
        );
        for &ip in &SERVERS[..2] {
            assert_eq!(tls_name(ip), Some("one.one.one.one"));
        }
        for &ip in &SERVERS[2..] {
            assert_eq!(tls_name(ip), Some("security.cloudflare-dns.com"));
        }
        for ip in [
            Ipv4Addr::new(1, 1, 1, 3),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::LOCALHOST,
        ] {
            assert_eq!(tls_name(ip), None);
        }
    }
    #[test]
    fn filtering_expires_even_when_a_cached_socket_stays_open() {
        let pool = Upstreams::new();
        let now = Instant::now();
        let t = now + Duration::from_secs(1);
        assert_eq!(pool.order(1, now, None), [0, 1, 2, 3]);
        pool.observe(1, 0, now, false);
        assert_eq!(pool.order(1, t, None), [1, 0, 2, 3]);
        pool.observe(1, 1, t, false);
        pool.observe(1, 2, t, false);
        pool.observe(1, 3, t, true);
        assert_eq!(pool.order(1, t, None), [3, 2, 0, 1]);
        assert!(pool.may_reuse(1, 3, t));
        let expiry = now + Duration::from_secs(60);
        assert!(!pool.may_reuse(1, 3, expiry));
        assert_eq!(pool.order(1, expiry, None), [0, 1, 3, 2]);
        assert_eq!(pool.order(2, expiry, None), [0, 1, 2, 3]);
        pool.observe(1, 0, expiry, false);
        assert_eq!(pool.order(2, expiry, None), [0, 1, 2, 3]);
    }
    #[test]
    fn recovery_and_stale_events_stay_in_the_right_tier() {
        let pool = Upstreams::new();
        let now = Instant::now();
        let later = now + Duration::from_millis(2);
        pool.order((), now, None);
        for i in 0..4 {
            pool.observe((), i, now, false);
        }
        assert_eq!(pool.order((), now, None), [0, 1, 2, 3]);
        pool.observe((), 3, later, true);
        assert_eq!(pool.order((), later, Some(3)), [2, 3, 0, 1]);
        pool.observe((), 1, later, true);
        pool.observe((), 1, now, false);
        assert!(!pool.may_reuse((), 2, later));
        assert_eq!(pool.order((), later, None), [1, 0, 3, 2]);
        assert_eq!(pool.order((), later, Some(1)), [0, 1, 3, 2]);
    }
    #[test]
    fn every_peer_gets_a_turn_without_extending_the_total_budget() {
        for (total, cap) in [(2900, 1400), (3650, 2050)] {
            let start = Instant::now();
            let end = start + Duration::from_millis(total);
            for attempts in 4..=5 {
                let mut now = start;
                for remaining in (1..=attempts).rev() {
                    let until = until(now, end, Duration::from_millis(cap), remaining);
                    assert!(until >= now + Duration::from_millis(525));
                    assert!(until <= end);
                    now = until;
                }
                assert_eq!(now, end);
            }
        }
    }
}
