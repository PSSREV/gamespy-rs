//! Global hardcoded per-client-IP rate limiter shared across all public services.
//!
//! Uses a sharded pure-`std` GCRA (Generic Cell Rate Algorithm) with a sustained
//! rate of [`GLOBAL_IP_RPS_LIMIT`] requests/second and matching burst capacity,
//! preventing fixed-window boundary doubling while staying zero-dependency.

use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Hardcoded global rate limit per canonical remote client IP across all public
/// services (HTTP via forwarded client IP, GP, Browser, Availability/QR2, NATNeg).
pub const GLOBAL_IP_RPS_LIMIT: u32 = 200;

const EMISSION_INTERVAL_MS: u64 = 1_000 / GLOBAL_IP_RPS_LIMIT as u64;
const _: () = assert!(GLOBAL_IP_RPS_LIMIT >= 1 && 1_000 % GLOBAL_IP_RPS_LIMIT as u64 == 0);

const EMISSION_INTERVAL: Duration = Duration::from_millis(EMISSION_INTERVAL_MS);
const BURST_TOLERANCE: Duration =
    Duration::from_millis((GLOBAL_IP_RPS_LIMIT as u64 - 1) * EMISSION_INTERVAL_MS);

const SHARD_COUNT: usize = 32;
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const SHARD_HIGH_WATER: usize = 4_096;
const SHARD_EVICT_TARGET: usize = SHARD_HIGH_WATER * 3 / 4;

struct Shard {
    entries: HashMap<IpAddr, Instant>,
    last_sweep: Instant,
}

impl Shard {
    fn new(now: Instant) -> Self {
        Self {
            entries: HashMap::new(),
            last_sweep: now,
        }
    }
}

/// Thread-safe, sharded GCRA per-IP rate limiter (200 RPS per canonical IP).
pub struct IpRateLimiter {
    hasher: RandomState,
    shards: [Mutex<Shard>; SHARD_COUNT],
}

impl Default for IpRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl IpRateLimiter {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            hasher: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::new(Shard::new(now))),
        }
    }

    /// Check and consume one request unit for `ip` at the current instant.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    /// Deterministic GCRA admission check for `ip` at timestamp `now`.
    pub fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let ip = crate::state::canonical_ip(ip);
        let shard_index = (self.hasher.hash_one(ip) as usize) & (SHARD_COUNT - 1);
        let mut shard = self.shards[shard_index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let due_sweep = now.saturating_duration_since(shard.last_sweep) >= SWEEP_INTERVAL;
        let needs_capacity =
            shard.entries.len() >= SHARD_HIGH_WATER && !shard.entries.contains_key(&ip);
        if due_sweep || needs_capacity {
            shard.entries.retain(|_, tat| *tat > now);
            shard.last_sweep = now;
            if shard.entries.len() >= SHARD_HIGH_WATER && !shard.entries.contains_key(&ip) {
                // Under a spoofed-IP flood, evict the soonest-to-expire entries first
                // so active flooders keep their high TAT debt while memory stays bounded.
                let mut by_tat: Vec<(IpAddr, Instant)> = shard
                    .entries
                    .iter()
                    .map(|(&addr, &tat)| (addr, tat))
                    .collect();
                let remove_count = shard.entries.len().saturating_sub(SHARD_EVICT_TARGET);
                if remove_count > 0 && remove_count < by_tat.len() {
                    by_tat.select_nth_unstable_by_key(remove_count, |&(_, tat)| tat);
                }
                for (addr, _) in by_tat.into_iter().take(remove_count) {
                    shard.entries.remove(&addr);
                }
            }
        }

        match shard.entries.get_mut(&ip) {
            Some(tat) if *tat > now => {
                if tat.saturating_duration_since(now) > BURST_TOLERANCE {
                    false
                } else {
                    *tat += EMISSION_INTERVAL;
                    true
                }
            }
            Some(tat) => {
                *tat = now + EMISSION_INTERVAL;
                true
            }
            None => {
                shard.entries.insert(ip, now + EMISSION_INTERVAL);
                true
            }
        }
    }

    /// Wrap this limiter as a shared predicate for `gamespy-runtime` services.
    pub fn as_check(self: &Arc<Self>) -> Arc<dyn Fn(IpAddr) -> bool + Send + Sync> {
        let limiter = Arc::clone(self);
        Arc::new(move |ip| limiter.allow(ip))
    }

    #[cfg(test)]
    fn tracked_ips(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entries
                    .len()
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn enforces_200_rps_burst_and_strict_sustained_rate_without_boundary_doubling() {
        assert_eq!(GLOBAL_IP_RPS_LIMIT, 200);
        let limiter = IpRateLimiter::new();
        let ip: IpAddr = "203.0.113.10".parse().unwrap();
        let t0 = Instant::now();

        for i in 0..GLOBAL_IP_RPS_LIMIT {
            assert!(
                limiter.allow_at(ip, t0),
                "request #{i} within burst must be allowed"
            );
        }
        assert!(
            !limiter.allow_at(ip, t0),
            "201st instantaneous request must be denied"
        );
        assert!(
            !limiter.allow_at(ip, t0 + Duration::from_millis(4)),
            "must still be denied before 5 ms refill"
        );
        assert!(
            limiter.allow_at(ip, t0 + Duration::from_millis(5)),
            "exactly one request must refill after 5 ms"
        );
        assert!(
            !limiter.allow_at(ip, t0 + Duration::from_millis(5)),
            "second request at 5 ms must be denied"
        );

        // No fixed-window boundary doubling: 1 ms before 1 s only allows at most 1 per 5 ms.
        let t_near_sec = t0 + Duration::from_millis(999);
        let mut allowed_at_boundary = 0;
        for _ in 0..250 {
            if limiter.allow_at(ip, t_near_sec) {
                allowed_at_boundary += 1;
            }
        }
        assert_eq!(allowed_at_boundary, 198);

        // Full idle second restores the complete 200-request burst.
        let t_idle = t_near_sec + Duration::from_secs(2);
        for i in 0..GLOBAL_IP_RPS_LIMIT {
            assert!(limiter.allow_at(ip, t_idle), "restored burst #{i}");
        }
        assert!(!limiter.allow_at(ip, t_idle));
    }

    #[test]
    fn ipv4_and_ipv4_mapped_ipv6_share_one_bucket_while_distinct_ips_are_isolated() {
        let limiter = IpRateLimiter::new();
        let v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let v6_mapped = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 42).to_ipv6_mapped());
        let other_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 43));
        let native_v6 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap());
        let now = Instant::now();

        for _ in 0..100 {
            assert!(limiter.allow_at(v4, now));
        }
        for _ in 0..100 {
            assert!(limiter.allow_at(v6_mapped, now));
        }
        assert!(!limiter.allow_at(v4, now));
        assert!(!limiter.allow_at(v6_mapped, now));

        assert!(limiter.allow_at(other_v4, now));
        assert!(limiter.allow_at(native_v6, now));
    }

    #[test]
    fn passive_cleanup_evicts_idle_ips_and_bounds_memory_under_ip_churn() {
        let limiter = IpRateLimiter::new();
        let t0 = Instant::now();

        for i in 0..500u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | i));
            assert!(limiter.allow_at(ip, t0));
        }
        assert_eq!(limiter.tracked_ips(), 500);

        // Touching each shard after >= 5 s removes idle entries whose TAT has passed.
        let t_later = t0 + SWEEP_INTERVAL + Duration::from_secs(1);
        for i in 0..256u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0000 | i));
            assert!(limiter.allow_at(ip, t_later));
        }
        assert_eq!(limiter.tracked_ips(), 256);

        // Simulated spoofed-IP flood within a single instant stays bounded by high-water eviction.
        let flooder = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
        for _ in 0..GLOBAL_IP_RPS_LIMIT {
            assert!(limiter.allow_at(flooder, t_later));
        }
        assert!(!limiter.allow_at(flooder, t_later));

        for i in 0..(SHARD_HIGH_WATER * SHARD_COUNT + 5_000) as u32 {
            let spoofed = IpAddr::V4(Ipv4Addr::from(0x6440_0000 + i));
            let _ = limiter.allow_at(spoofed, t_later);
        }
        assert!(limiter.tracked_ips() <= SHARD_HIGH_WATER * SHARD_COUNT);
        // Active flooder with maximum TAT debt remains tracked and denied.
        assert!(!limiter.allow_at(flooder, t_later));
    }
}
