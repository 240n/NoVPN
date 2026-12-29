//! Connection priority for the two fixed upstreams. The caller owns sockets,
//! binding, protocol checks and the total deadline. No background I/O.
//! State is deliberately local to one resolver instance and one route.
use std::{
    net::Ipv4Addr,
    sync::Mutex,
    time::{Duration, Instant},
};

pub(crate) const SERVERS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)];
const HOLD: Duration = Duration::from_secs(60);

struct State<K> {
    path: K,
    last: [Option<(Instant, bool)>; SERVERS.len()],
}

pub(crate) struct Pool<K>(Mutex<Option<State<K>>>);
impl<K: Copy + Eq> Pool<K> {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// Prefer healthy peers, then untested ones. No timer is armed.
    /// The encrypted resolver may try a different filtering policy only
    /// after *both* ordinary peers failed recently on this exact path.
    pub(crate) fn preference(&self, path: K, now: Instant) -> (usize, bool) {
        let mut locked = self.0.lock().unwrap();
        if locked.as_ref().is_none_or(|s| s.path != path) {
            *locked = Some(State {
                path,
                last: [None; SERVERS.len()],
            });
        }
        let state = locked.as_ref().unwrap();
        let rank = |index: &usize| match state.last[*index] {
            Some((at, ok)) if now.saturating_duration_since(at) < HOLD => {
                if ok {
                    0
                } else {
                    2
                }
            }
            _ => 1,
        };
        let first = (0..SERVERS.len()).min_by_key(rank).unwrap_or(0);
        (first, rank(&first) == 2)
    }

    /// Use the start time, so a late timeout cannot overwrite a more
    /// recent successful exchange or influence the next network generation.
    pub(crate) fn observe(&self, path: K, index: usize, began: Instant, ok: bool) {
        let mut locked = self.0.lock().unwrap();
        let Some(state) = locked.as_mut().filter(|s| s.path == path) else {
            return;
        };
        let last = &mut state.last[index];
        if last.is_none_or(|(at, _)| began > at) {
            *last = Some((began, ok));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failover_is_temporary_local_and_ordered() {
        let pool = Pool::new();
        let other = Pool::new();
        let t = Instant::now();
        let later = t + Duration::from_millis(1);
        assert_eq!(pool.preference(1, t).0, 0);
        pool.observe(1, 0, t, false);
        assert_eq!(pool.preference(1, t).0, 1);
        pool.observe(1, 1, later, true);
        pool.observe(1, 1, t, false);
        assert_eq!(pool.preference(1, later).0, 1);
        assert_eq!(other.preference(1, later).0, 0);
        assert_eq!(pool.preference(1, later + HOLD).0, 0);
        pool.observe(1, 0, later + HOLD, false);
        assert_eq!(pool.preference(2, later + HOLD).0, 0);
        pool.observe(1, 1, later + HOLD, true);
        assert_eq!(pool.preference(2, later + HOLD).0, 0);
    }
    #[test]
    fn retry_the_primary_if_both_failed_or_it_returns() {
        let pool = Pool::new();
        let t = Instant::now();
        let later = t + Duration::from_secs(1);
        assert_eq!(pool.preference((), t).0, 0);
        pool.observe((), 0, t, false);
        pool.observe((), 1, t, false);
        assert_eq!(pool.preference((), t).0, 0);
        pool.observe((), 0, later, true);
        pool.observe((), 0, t, false);
        assert_eq!(pool.preference((), later).0, 0);
        assert_eq!(SERVERS.map(|ip| ip.to_string()), ["1.1.1.1", "1.0.0.1"]);
    }
}
