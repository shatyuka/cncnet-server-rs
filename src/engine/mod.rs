//! Protocol engines. Session state is owned by one data-plane thread;
//! engines do not block or allocate while forwarding.

use std::net::IpAddr;

use crate::protocol::Endpoint;

pub mod ping;
pub mod v2;
pub mod v3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    Forward(Endpoint),
    Echo(usize),
}

pub trait Engine {
    /// Processes one received datagram (`buf` is exactly the received bytes).
    /// `now_secs` is the batch timestamp supplied by the data-plane loop so the
    /// hot path does not read the clock once per datagram.
    fn handle(&mut self, buf: &[u8], from: Endpoint, now_secs: u64) -> Action;

    /// Number of registered clients.
    fn client_count(&self) -> usize;

    /// Expires inactive sessions and rotates fixed-window rate limits.
    fn expire(&mut self, now_secs: u64) -> usize;
}

/// Maintenance switch shared by the data plane and control plane.
#[derive(Clone, Default)]
pub struct MaintenanceFlag(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl MaintenanceFlag {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn load(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[inline]
    pub fn store(&self, value: bool) {
        self.0.store(value, std::sync::atomic::Ordering::Relaxed)
    }

    #[inline]
    pub fn toggle(&self) -> bool {
        !self.0.fetch_xor(true, std::sync::atomic::Ordering::Relaxed)
    }
}

/// Per-IP request accounting used by rate limiters.
#[derive(Debug, Default)]
pub struct IpCounter {
    counts: std::collections::HashMap<IpAddr, u32>,
}

impl IpCounter {
    #[inline]
    pub fn get(&self, ip: IpAddr) -> u32 {
        self.counts.get(&ip).copied().unwrap_or(0)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.counts.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub fn increment(&mut self, ip: IpAddr) -> u32 {
        let count = self.counts.entry(ip).or_insert(0);
        *count = count.saturating_add(1);
        *count
    }

    pub fn clear(&mut self) {
        self.counts.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_counter_counts_exact_ips() {
        let mut counter = IpCounter::default();
        let v4: IpAddr = "1.2.3.4".parse().unwrap();
        let v6: IpAddr = "::ffff:1.2.3.4".parse().unwrap();
        assert_eq!(counter.increment(v4), 1);
        assert_eq!(counter.increment(v4), 2);
        assert_eq!(counter.get(v6), 0);
        assert_eq!(counter.increment(v6), 1);
        assert_eq!(counter.len(), 2);
        counter.clear();
        assert!(counter.is_empty());
    }
}
