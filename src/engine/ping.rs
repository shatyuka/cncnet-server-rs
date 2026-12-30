//! Tunnel-port echo rate limiting.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::{PING_REQUEST_LEN, PING_RESPONSE_LEN, Settings};
use crate::protocol::normalize_ip;

pub const PING_WINDOW_SECS: u64 = 60;

pub struct PingState {
    /// Requests answered per IP in the current fixed window.
    per_ip: HashMap<IpAddr, u32>,
    window_start_secs: Option<u64>,
    max_per_ip: u32,
    max_global: u64,
    budget_units: Option<u64>,
    last_refill_secs: u64,
}

impl PingState {
    pub fn new(settings: &Settings) -> Self {
        Self {
            per_ip: HashMap::with_capacity(64),
            window_start_secs: None,
            max_per_ip: settings.max_pings_per_ip as u32,
            max_global: settings.max_pings_global as u64,
            budget_units: None,
            last_refill_secs: 0,
        }
    }

    #[inline]
    pub fn matches(buf: &[u8], sender_id: u32, receiver_id: u32) -> bool {
        sender_id == 0 && receiver_id == 0 && buf.len() == PING_REQUEST_LEN
    }

    /// Returns the reply length when `ip` is within the per-IP window and
    /// the global reply budget.
    #[inline]
    pub fn try_accept(&mut self, ip: IpAddr, now_secs: u64) -> Option<usize> {
        if self.max_per_ip == 0 || self.max_global == 0 {
            return None;
        }

        self.rotate(now_secs);
        self.refill_budget(now_secs);

        let ip = normalize_ip(ip);
        let answered = self.per_ip.get(&ip).copied().unwrap_or(0);
        if answered >= self.max_per_ip {
            return None;
        }

        let budget = self.budget_units?;
        if budget < PING_WINDOW_SECS {
            return None;
        }

        self.budget_units = Some(budget - PING_WINDOW_SECS);
        self.per_ip.insert(ip, answered + 1);
        Some(PING_RESPONSE_LEN)
    }

    /// Starts a new per-IP window when the current one has elapsed. The
    /// global reply budget keeps its own refill timeline.
    pub fn rotate(&mut self, now_secs: u64) {
        let Some(window_start_secs) = self.window_start_secs else {
            self.window_start_secs = Some(now_secs);
            return;
        };
        if now_secs.saturating_sub(window_start_secs) >= PING_WINDOW_SECS {
            self.per_ip.clear();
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
    pub fn global_count(&self) -> u32 {
        self.per_ip.values().sum()
    }

    #[cfg(test)]
    pub fn ip_count(&self) -> usize {
        self.per_ip.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut state = PingState::new(&settings(10, 2));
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
        let mut state = PingState::new(&settings(10, 1));
        assert_eq!(state.try_accept(v4, 0), Some(12));
        assert_eq!(state.try_accept(mapped, 1), None);
        assert_eq!(state.ip_count(), 1);
    }

    #[test]
    fn fixed_window_resets_per_ip_quotas() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let mut state = PingState::new(&settings(10, 2));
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
        let mut state = PingState::new(&settings(2, 5));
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
        let mut state = PingState::new(&settings(3, 1));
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
        let mut state = PingState::new(&settings(1, 1));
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
        let mut state = PingState::new(&settings(0, 5));
        assert_eq!(state.try_accept(ip, 1), None);
        let mut state = PingState::new(&settings(10, 0));
        assert_eq!(state.try_accept(ip, 1), None);
        assert_eq!(state.try_accept(ip, 2), None);
        assert_eq!(state.ip_count(), 0);
    }
}
