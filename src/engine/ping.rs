//! Tunnel-port echo rate limiting.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::{PING_REQUEST_LEN, PING_RESPONSE_LEN, Settings};
use crate::local_ip::LocalIps;
use crate::protocol::accounting_key;

pub const PING_WINDOW_SECS: u64 = 60;
const REPLY_COST_UNITS: u64 = PING_WINDOW_SECS;

/// Per-prefix window quota plus one continuously refilled global reply budget.
pub(crate) struct ReplyBudget {
    per_key: HashMap<IpAddr, u32>,
    window_start_secs: Option<u64>,
    max_per_key: u32,
    max_global: u64,
    max_tracked_keys: usize,
    budget_units: Option<u64>,
    last_refill_secs: u64,
    local_ips: LocalIps,
}

impl ReplyBudget {
    pub fn new(max_per_key: u32, max_global: u64, local_ips: LocalIps) -> Self {
        let max_tracked_keys = usize::try_from(max_global.saturating_mul(2))
            .unwrap_or(usize::MAX)
            .max(1);
        Self {
            per_key: HashMap::with_capacity(64),
            window_start_secs: None,
            max_per_key,
            max_global,
            max_tracked_keys,
            budget_units: None,
            last_refill_secs: 0,
            local_ips,
        }
    }

    #[inline]
    pub fn try_acquire(&mut self, ip: IpAddr, now_secs: u64) -> bool {
        if self.max_per_key == 0 || self.max_global == 0 {
            return false;
        }
        if self.local_ips.is_local(ip) {
            return true;
        }

        self.rotate(now_secs);
        self.refill_budget(now_secs);

        let key = accounting_key(ip);
        let answered = self.per_key.get(&key).copied().unwrap_or(0);
        if answered >= self.max_per_key {
            return false;
        }
        if answered == 0 && self.per_key.len() >= self.max_tracked_keys {
            return false;
        }

        let Some(budget) = self.budget_units else {
            return false;
        };
        if budget < REPLY_COST_UNITS {
            return false;
        }

        self.budget_units = Some(budget - REPLY_COST_UNITS);
        self.per_key.insert(key, answered + 1);
        true
    }

    /// Starts a new per-prefix window when the current one elapsed. The global
    /// reply budget keeps its own refill timeline.
    pub fn rotate(&mut self, now_secs: u64) {
        let Some(window_start_secs) = self.window_start_secs else {
            self.window_start_secs = Some(now_secs);
            return;
        };
        if now_secs.saturating_sub(window_start_secs) >= PING_WINDOW_SECS {
            self.per_key.clear();
            self.window_start_secs = Some(now_secs);
        }
    }

    fn refill_budget(&mut self, now_secs: u64) {
        let cap = self.max_global.saturating_mul(PING_WINDOW_SECS);
        match self.budget_units {
            None => {
                self.budget_units = Some(cap);
                self.last_refill_secs = now_secs;
            }
            Some(units) => {
                let elapsed = now_secs.saturating_sub(self.last_refill_secs);
                let refilled = units.saturating_add(elapsed.saturating_mul(self.max_global));
                self.budget_units = Some(refilled.min(cap));
                self.last_refill_secs = now_secs;
            }
        }
    }

    #[cfg(test)]
    pub fn count_for(&self, ip: IpAddr) -> u32 {
        self.per_key.get(&accounting_key(ip)).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub fn global_count(&self) -> u32 {
        self.per_key.values().sum()
    }

    #[cfg(test)]
    pub fn key_count(&self) -> usize {
        self.per_key.len()
    }
}

pub struct PingState {
    budget: ReplyBudget,
}

impl PingState {
    pub fn new(settings: &Settings, local_ips: LocalIps) -> Self {
        Self {
            budget: ReplyBudget::new(
                settings.max_pings_per_ip as u32,
                settings.max_pings_global as u64,
                local_ips,
            ),
        }
    }

    #[inline]
    pub fn matches(buf: &[u8], sender_id: u32, receiver_id: u32) -> bool {
        sender_id == 0 && receiver_id == 0 && buf.len() == PING_REQUEST_LEN
    }

    /// Returns the reply length when `ip` is within the per-prefix window and
    /// the global reply budget. Configured local sources skip both quotas.
    #[inline]
    pub fn try_accept(&mut self, ip: IpAddr, now_secs: u64) -> Option<usize> {
        self.budget.try_acquire(ip, now_secs).then_some(PING_RESPONSE_LEN)
    }

    pub fn rotate(&mut self, now_secs: u64) {
        self.budget.rotate(now_secs);
    }

    #[cfg(test)]
    pub fn global_count(&self) -> u32 {
        self.budget.global_count()
    }

    #[cfg(test)]
    pub fn ip_count(&self) -> usize {
        self.budget.key_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn settings(max_global: u16, max_per_ip: u16) -> Settings {
        Settings {
            max_pings_global: max_global,
            max_pings_per_ip: max_per_ip,
            ..Settings::default()
        }
    }

    #[test]
    fn zero_ids_and_exact_length_only() {
        let request = [0u8; 50];
        assert!(PingState::matches(&request, 0, 0));
        assert!(!PingState::matches(&request[..49], 0, 0));
        assert!(!PingState::matches(&request, 1, 0));
        assert!(!PingState::matches(&request, 0, 1));
    }

    #[test]
    fn per_ip_quota_is_shared_across_source_ports() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let mut state = PingState::new(&settings(10, 2), LocalIps::default());
        assert_eq!(state.try_accept(ip, 1000), Some(12));
        assert_eq!(state.try_accept(ip, 1000), Some(12));
        assert_eq!(state.try_accept(ip, 1000), None);
        assert_eq!(state.try_accept(ip, 1001), None);
        assert_eq!(state.global_count(), 2);
        assert_eq!(state.ip_count(), 1);
    }

    #[test]
    fn mapped_ipv4_shares_quota_with_ipv4() {
        let v4: IpAddr = "8.8.8.8".parse().unwrap();
        let mapped: IpAddr = "::ffff:8.8.8.8".parse().unwrap();
        let mut state = PingState::new(&settings(10, 1), LocalIps::default());
        assert_eq!(state.try_accept(v4, 0), Some(12));
        assert_eq!(state.try_accept(mapped, 1), None);
        assert_eq!(state.ip_count(), 1);
    }

    #[test]
    fn ipv6_same_64_shares_quota_but_other_prefix_is_independent() {
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let second: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let mut state = PingState::new(&settings(10, 2), LocalIps::default());
        assert_eq!(state.try_accept(first, 0), Some(12));
        assert_eq!(state.try_accept(second, 0), Some(12));
        assert_eq!(state.try_accept(first, 0), None);
        assert_eq!(state.try_accept(second, 0), None);
        assert_eq!(state.try_accept(other_prefix, 0), Some(12));
        assert_eq!(state.ip_count(), 2);
    }

    #[test]
    fn fixed_window_resets_per_ip_quotas() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let mut state = PingState::new(&settings(10, 2), LocalIps::default());
        assert_eq!(state.try_accept(ip, 1_000), Some(12));
        assert_eq!(state.try_accept(ip, 1_000), Some(12));
        assert_eq!(state.try_accept(ip, 1_059), None);
        assert_eq!(state.try_accept(ip, 1_060), Some(12));
        assert_eq!(state.ip_count(), 1);
    }

    #[test]
    fn global_budget_refills_continuously_up_to_its_cap() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let other: IpAddr = "1.1.1.1".parse().unwrap();
        let mut state = PingState::new(&settings(2, 5), LocalIps::default());
        assert_eq!(state.try_accept(ip, 0), Some(12));
        assert_eq!(state.try_accept(ip, 0), Some(12));
        assert_eq!(state.try_accept(other, 30), Some(12));
        assert_eq!(state.try_accept(other, 30), None);
        assert_eq!(state.try_accept(other, 59), None);
        assert_eq!(state.try_accept(other, 60), Some(12));
        assert_eq!(state.try_accept(other, 120), Some(12));
        assert_eq!(state.try_accept(other, 121), Some(12));
    }

    #[test]
    fn over_limit_ip_does_not_spend_global_budget() {
        let noisy: IpAddr = "10.0.0.1".parse().unwrap();
        let other: IpAddr = "10.0.0.2".parse().unwrap();
        let mut state = PingState::new(&settings(3, 1), LocalIps::default());
        assert_eq!(state.try_accept(noisy, 0), Some(12));
        for _ in 0..100 {
            assert_eq!(state.try_accept(noisy, 0), None);
        }
        assert_eq!(state.try_accept(other, 0), Some(12));
        assert_eq!(state.try_accept(other, 0), None);
        assert_eq!(state.try_accept(noisy, 60), Some(12));
    }

    #[test]
    fn global_budget_survives_per_ip_window_reset() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let other: IpAddr = "1.1.1.1".parse().unwrap();
        let mut state = PingState::new(&settings(1, 1), LocalIps::default());
        assert_eq!(state.try_accept(ip, 0), Some(12));
        assert_eq!(state.try_accept(ip, 30), None);
        // At 60 seconds the per-IP window rotates independently of the global budget.
        assert_eq!(state.try_accept(ip, 60), Some(12));
        assert_eq!(state.global_count(), 1);
        // Partial refill at 101 is not enough; 120 supplies the full next reply.
        assert_eq!(state.try_accept(other, 101), None);
        assert_eq!(state.try_accept(other, 120), Some(12));
    }

    #[test]
    fn zero_limits_disable_pings() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let mut state = PingState::new(&settings(0, 5), LocalIps::default());
        assert_eq!(state.try_accept(ip, 1), None);
        let mut state = PingState::new(&settings(10, 0), LocalIps::default());
        assert_eq!(state.try_accept(ip, 1), None);
        assert_eq!(state.try_accept(ip, 2), None);
        assert_eq!(state.ip_count(), 0);
    }

    #[test]
    fn local_ip_is_not_rate_limited_and_does_not_spend_global_budget() {
        let local: IpAddr = "192.0.2.10".parse().unwrap();
        let remote: IpAddr = "198.51.100.10".parse().unwrap();
        let mut state = PingState::new(
            &settings(1, 1),
            LocalIps::from_ips([
                local,
                "127.0.0.1".parse().unwrap(),
                "::1".parse().unwrap(),
                "::ffff:192.0.2.10".parse().unwrap(),
            ]),
        );
        for _ in 0..100 {
            assert_eq!(state.try_accept(local, 0), Some(12));
            assert_eq!(
                state.try_accept("::ffff:192.0.2.10".parse().unwrap(), 0),
                Some(12)
            );
            assert_eq!(state.try_accept("127.0.0.1".parse().unwrap(), 0), Some(12));
            assert_eq!(state.try_accept("::1".parse().unwrap(), 0), Some(12));
        }
        assert_eq!(state.global_count(), 0);
        assert_eq!(state.ip_count(), 0);
        assert_eq!(state.try_accept(remote, 0), Some(12));
        assert_eq!(state.try_accept(remote, 0), None);
        assert_eq!(state.try_accept(local, 0), Some(12));
    }

    #[test]
    fn local_ip_still_requires_positive_limits() {
        let local: IpAddr = "192.0.2.10".parse().unwrap();
        let remote: IpAddr = "198.51.100.10".parse().unwrap();
        let local_ips = LocalIps::from_ips([local]);
        for state_settings in [settings(0, 5), settings(10, 0), settings(0, 0)] {
            let mut state = PingState::new(&state_settings, local_ips.clone());
            assert_eq!(state.try_accept(local, 0), None);
            assert_eq!(state.try_accept(remote, 0), None);
            assert_eq!(state.global_count(), 0);
        }
    }

    #[test]
    fn loopback_is_not_exempt_on_an_empty_set() {
        let state_settings = settings(1, 1);
        let mut state = PingState::new(&state_settings, LocalIps::default());
        assert_eq!(state.try_accept("127.0.0.1".parse().unwrap(), 0), Some(12));
        assert_eq!(state.try_accept("127.0.0.1".parse().unwrap(), 0), None);
        assert_eq!(state.global_count(), 1);
    }

    #[test]
    fn local_ip_exemption_does_not_rotate_or_refill_quotas() {
        let local: IpAddr = "192.0.2.10".parse().unwrap();
        let remote: IpAddr = "198.51.100.10".parse().unwrap();
        let mut state = PingState::new(&settings(1, 5), LocalIps::from_ips([local]));
        assert_eq!(state.try_accept(remote, 0), Some(12));
        assert_eq!(state.try_accept(local, 30), Some(12));
        assert_eq!(state.try_accept(local, 59), Some(12));
        assert_eq!(state.try_accept(remote, 59), None);
    }

    #[test]
    fn reply_budget_tracks_bounded_keys() {
        let mut budget = ReplyBudget::new(20, 2, LocalIps::default());
        assert_eq!(budget.max_tracked_keys, 4);
        let addresses: Vec<IpAddr> = (0..5u8)
            .map(|index| IpAddr::from([198, 51, 100, index + 1]))
            .collect();
        assert!(budget.try_acquire(addresses[0], 0));
        for address in &addresses[1..4] {
            budget.per_key.insert(accounting_key(*address), 1);
        }
        assert_eq!(budget.key_count(), budget.max_tracked_keys);

        budget.budget_units = Some(120);
        assert!(!budget.try_acquire(addresses[4], 0));
        assert_eq!(budget.budget_units, Some(120));
        assert_eq!(budget.key_count(), 4);

        assert!(budget.try_acquire(addresses[0], 0));
        assert_eq!(budget.count_for(addresses[0]), 2);
        assert_eq!(budget.key_count(), 4);
    }
}
