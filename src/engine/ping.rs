//! Tunnel-port echo service.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use crate::config::{PING_REQUEST_LEN, PING_RESPONSE_LEN, Settings};

pub struct PingState {
    /// Requests answered per source endpoint in the current cycle.
    per_source: HashMap<SourceKey, u32>,
    max_global_sources: usize,
    max_per_source: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SourceKey {
    addr: SocketAddr,
}

impl SourceKey {
    #[inline]
    fn from_endpoint(ip: IpAddr, port: u16) -> Self {
        Self {
            addr: SocketAddr::new(ip, port),
        }
    }
}

impl PingState {
    pub fn new(settings: &Settings) -> Self {
        Self {
            per_source: HashMap::with_capacity(64),
            max_global_sources: settings.max_pings_global as usize,
            max_per_source: settings.max_pings_per_ip as u32,
        }
    }

    #[inline]
    pub fn matches(buf: &[u8], sender_id: u32, receiver_id: u32) -> bool {
        sender_id == 0 && receiver_id == 0 && buf.len() == PING_REQUEST_LEN
    }

    /// Returns the reply length when `ip:port` is within both limits.
    #[inline]
    pub fn try_accept(&mut self, ip: IpAddr, port: u16) -> Option<usize> {
        if self.max_per_source == 0 || self.max_global_sources == 0 {
            return None;
        }
        let key = SourceKey::from_endpoint(ip, port);
        if let Some(count) = self.per_source.get_mut(&key) {
            if *count >= self.max_per_source {
                return None;
            }
            *count += 1;
        } else {
            if self.per_source.len() >= self.max_global_sources {
                return None;
            }
            self.per_source.insert(key, 1);
        }
        Some(PING_RESPONSE_LEN)
    }

    pub fn reset(&mut self) {
        self.per_source.clear();
    }

    #[cfg(test)]
    pub fn global_count(&self) -> u32 {
        self.per_source.values().sum()
    }

    #[cfg(test)]
    pub fn source_count(&self) -> usize {
        self.per_source.len()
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
    fn per_source_and_global_limits() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let mut state = PingState::new(&settings(2, 2));
        assert_eq!(state.try_accept(ip, 1000), Some(12));
        assert_eq!(state.try_accept(ip, 1000), Some(12));
        assert_eq!(state.try_accept(ip, 1000), None);
        assert_eq!(state.try_accept(ip, 1001), Some(12));
        assert_eq!(state.try_accept(ip, 1001), Some(12));
        assert_eq!(state.try_accept(ip, 1001), None);
        // Global cap rejects new sources while existing ones keep their quota.
        assert_eq!(state.try_accept(ip, 1002), None);
        assert_eq!(state.try_accept(ip, 1000), None);
        assert_eq!(state.source_count(), 2);
        state.reset();
        assert_eq!(state.source_count(), 0);
        assert_eq!(state.try_accept(ip, 1002), Some(12));
    }

    #[test]
    fn zero_limits_disable_pings() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let mut state = PingState::new(&settings(0, 5));
        assert_eq!(state.try_accept(ip, 1), None);
        let mut state = PingState::new(&settings(10, 0));
        assert_eq!(state.try_accept(ip, 1), None);
        assert_eq!(state.try_accept(ip, 2), None);
        assert_eq!(state.source_count(), 0);
    }
}
