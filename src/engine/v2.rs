//! V2 relay engine.
//!
//! Identifiers come from the HTTP lobby endpoint (`GET /request?clients=N`).
//! A reserved identifier binds to the first endpoint that sends with it;
//! unbound slots are claimed by whichever endpoint sends first.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::clock::Clock;
use crate::config::Settings;
use crate::protocol::v2::{CLIENT_ID_BOUND, Header, MAX_LOBBY_CLIENTS, MAX_V2_CLIENTS, MIN_LOBBY_CLIENTS};
use crate::protocol::{Endpoint, normalize_ip};

use super::ping::PingState;
use super::{Action, Engine, MaintenanceFlag};

pub const MAX_REQUESTS_GLOBAL: usize = 1000;

#[derive(Debug, Clone)]
struct Slot {
    bound: Option<Endpoint>,
    requester: Option<IpAddr>,
    last_seen_secs: u64,
}

impl Slot {
    fn reserved(now_secs: u64, requester: IpAddr) -> Self {
        Self {
            bound: None,
            requester: Some(normalize_ip(requester)),
            last_seen_secs: now_secs,
        }
    }
}

pub struct V2Engine {
    clock: Clock,
    max_clients: usize,
    ip_limit: usize,
    client_timeout_secs: u64,
    maintenance: MaintenanceFlag,
    slots: HashMap<u16, Slot>,
    slots_per_requester: HashMap<IpAddr, usize>,
    pings: PingState,
}

impl V2Engine {
    pub fn new(settings: &Settings, maintenance: MaintenanceFlag, clock: Clock) -> Self {
        Self {
            clock,
            max_clients: settings.max_clients,
            ip_limit: settings.ip_limit,
            client_timeout_secs: settings.client_timeout,
            maintenance,
            slots: HashMap::with_capacity(settings.max_clients.min(65536)),
            slots_per_requester: HashMap::new(),
            pings: PingState::new(settings),
        }
    }

    /// Number of slots currently holding either a reservation or a live client.
    pub fn occupied(&self) -> usize {
        self.slots.len()
    }

    #[cfg(test)]
    pub fn claimed_count(&self) -> usize {
        self.slots.values().filter(|s| s.bound.is_some()).count()
    }

    pub fn maintenance_flag(&self) -> MaintenanceFlag {
        self.maintenance.clone()
    }
}

impl Engine for V2Engine {
    #[inline]
    fn handle(&mut self, buf: &[u8], from: Endpoint, now_secs: u64) -> Action {
        let Some(header) = Header::parse(buf) else {
            return Action::None;
        };

        if header.sender_id == 0 && header.receiver_id == 0 {
            if PingState::matches(buf, 0, 0) {
                if let Some(len) = self.pings.try_accept(from.ip, now_secs) {
                    return Action::Echo(len);
                }
                tracing::warn!(target: "cncnet_server::server", "Ping limit reached.");
            }
            return Action::None;
        }
        if header.sender_id == header.receiver_id || !from.is_usable() {
            return Action::None;
        }

        let now = now_secs;
        let Some(slot) = self.slots.get_mut(&header.sender_id) else {
            return Action::None;
        };
        match slot.bound {
            None => {
                slot.bound = Some(from);
                slot.last_seen_secs = now;
            }
            Some(bound) if bound == from => {
                slot.last_seen_secs = now;
            }
            Some(_) => return Action::None,
        }

        match self.slots.get(&header.receiver_id).and_then(|s| s.bound) {
            Some(receiver) if receiver != from => Action::Forward(receiver),
            _ => Action::None,
        }
    }

    fn client_count(&self) -> usize {
        self.slots.len()
    }

    fn expire(&mut self, now_secs: u64) -> usize {
        let timeout = self.client_timeout_secs;
        let mut expired_requesters = Vec::new();
        for slot in self.slots.values() {
            if now_secs.saturating_sub(slot.last_seen_secs) >= timeout
                && let Some(requester) = slot.requester
            {
                expired_requesters.push(requester);
            }
        }
        for requester in expired_requesters {
            self.decrement_requester(requester);
        }
        self.slots
            .retain(|_, slot| now_secs.saturating_sub(slot.last_seen_secs) < timeout);
        self.pings.rotate(now_secs);
        self.slots.len()
    }
}

/// Result of a lobby reservation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reservation {
    /// Identifiers handed out, in allocation order.
    Granted(Vec<i32>),
    Maintenance,
    InvalidCount,
    InsufficientCapacity,
    RequesterLimit,
}

impl V2Engine {
    fn decrement_requester(&mut self, requester: IpAddr) {
        if let Some(count) = self.slots_per_requester.get_mut(&requester) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.slots_per_requester.remove(&requester);
            }
        }
    }

    /// Reserves identifiers for an HTTP lobby request on the data thread.
    pub fn reserve(&mut self, requested: i64, requester: IpAddr) -> Reservation {
        if self.maintenance.load() {
            return Reservation::Maintenance;
        }
        if !(MIN_LOBBY_CLIENTS as i64..=MAX_LOBBY_CLIENTS as i64).contains(&requested) {
            return Reservation::InvalidCount;
        }
        let wanted = requested as usize;
        let capacity = self.max_clients.min(MAX_V2_CLIENTS);
        if self.slots.len() + wanted > capacity {
            return Reservation::InsufficientCapacity;
        }
        let requester = normalize_ip(requester);
        let held = self.slots_per_requester.get(&requester).copied().unwrap_or(0);
        let requester_capacity = self.ip_limit.saturating_mul(MAX_LOBBY_CLIENTS as usize);
        if held + wanted > requester_capacity {
            return Reservation::RequesterLimit;
        }
        let mut ids = Vec::with_capacity(wanted);
        let mut attempts = 0usize;
        let random_attempts = wanted.saturating_mul(64).max(1024);
        while ids.len() < wanted {
            attempts += 1;
            if attempts <= random_attempts {
                let candidate = random_client_id();
                if !self.slots.contains_key(&candidate) {
                    self.slots
                        .insert(candidate, Slot::reserved(self.clock.now_secs(), requester));
                    ids.push(candidate as i32);
                }
                continue;
            }
            let mut found = None;
            for candidate in 1..=MAX_V2_CLIENTS as u16 {
                if !self.slots.contains_key(&candidate) {
                    found = Some(candidate);
                    break;
                }
            }
            let Some(candidate) = found else {
                for id in &ids {
                    self.slots.remove(&(*id as u16));
                }
                return Reservation::InsufficientCapacity;
            };
            self.slots
                .insert(candidate, Slot::reserved(self.clock.now_secs(), requester));
            ids.push(candidate as i32);
        }
        *self.slots_per_requester.entry(requester).or_insert(0) += wanted;
        Reservation::Granted(ids)
    }
}

fn random_client_id() -> u16 {
    loop {
        let mut bytes = [0u8; 4];
        if getrandom::fill(&mut bytes).is_err() {
            let seed = crate::clock::unix_secs() as u32 ^ (std::process::id().rotate_left(16));
            bytes = seed.to_le_bytes();
        }
        let value = u32::from_le_bytes(bytes) % CLIENT_ID_BOUND;
        if value != 0 {
            return value as u16;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requester(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn reserve_enforces_id_space_even_when_max_clients_is_larger() {
        let settings = Settings {
            max_clients: MAX_V2_CLIENTS + 128,
            ..Settings::default()
        };
        let mut engine = V2Engine::new(&settings, MaintenanceFlag::new(), Clock::new());
        engine.slots.clear();
        for id in 1..=MAX_V2_CLIENTS as u16 {
            engine.slots.insert(id, Slot::reserved(0, requester("127.0.0.1")));
        }
        assert!(matches!(
            engine.reserve(2, requester("127.0.0.1")),
            Reservation::InsufficientCapacity
        ));
        assert_eq!(engine.slots.len(), MAX_V2_CLIENTS);
    }

    #[test]
    fn reserve_finishes_near_capacity_with_deterministic_scan() {
        let settings = Settings {
            max_clients: MAX_V2_CLIENTS,
            ..Settings::default()
        };
        let mut engine = V2Engine::new(&settings, MaintenanceFlag::new(), Clock::new());
        engine.slots.clear();
        for id in 1..=(MAX_V2_CLIENTS - 3) as u16 {
            engine.slots.insert(id, Slot::reserved(0, requester("127.0.0.1")));
        }
        let Reservation::Granted(ids) = engine.reserve(3, requester("127.0.0.1")) else {
            panic!("reserve should find the remaining free IDs");
        };
        assert_eq!(ids.len(), 3);
        assert_eq!(engine.slots.len(), MAX_V2_CLIENTS);
        assert!(matches!(
            engine.reserve(2, requester("127.0.0.1")),
            Reservation::InsufficientCapacity
        ));
    }

    #[test]
    fn requester_cannot_hold_more_than_its_slot_cap() {
        let settings = Settings {
            max_clients: 200,
            ip_limit: 1,
            client_timeout: 60,
            ..Settings::default()
        };
        let mut engine = V2Engine::new(&settings, MaintenanceFlag::new(), Clock::new());
        let a = requester("198.51.100.10");
        let b = requester("203.0.113.20");
        assert!(matches!(engine.reserve(8, a), Reservation::Granted(ref ids) if ids.len() == 8));
        assert!(matches!(engine.reserve(2, a), Reservation::RequesterLimit));
        assert_eq!(engine.occupied(), 8);
        assert!(matches!(engine.reserve(8, b), Reservation::Granted(ref ids) if ids.len() == 8));
        assert_eq!(engine.occupied(), 16);
    }

    #[test]
    fn requester_slots_are_released_when_reservations_expire() {
        let settings = Settings {
            max_clients: 200,
            ip_limit: 1,
            client_timeout: 30,
            ..Settings::default()
        };
        let mut engine = V2Engine::new(&settings, MaintenanceFlag::new(), Clock::new());
        let a = requester("198.51.100.10");
        assert!(matches!(engine.reserve(8, a), Reservation::Granted(_)));
        assert!(matches!(engine.reserve(2, a), Reservation::RequesterLimit));
        assert_eq!(engine.expire(30), 0);
        assert!(matches!(engine.reserve(8, a), Reservation::Granted(ref ids) if ids.len() == 8));
        assert_eq!(engine.occupied(), 8);
    }

    #[test]
    fn mapped_ipv4_requester_shares_slot_accounting() {
        let settings = Settings {
            max_clients: 200,
            ip_limit: 1,
            ..Settings::default()
        };
        let mut engine = V2Engine::new(&settings, MaintenanceFlag::new(), Clock::new());
        let v4 = requester("198.51.100.10");
        let mapped = requester("::ffff:198.51.100.10");
        assert!(matches!(engine.reserve(8, v4), Reservation::Granted(_)));
        assert!(matches!(engine.reserve(2, mapped), Reservation::RequesterLimit));
    }
}
