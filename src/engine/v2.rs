//! V2 relay engine.
//!
//! Identifiers come from the HTTP lobby endpoint (`GET /request?clients=N`).
//! A reserved identifier binds to the first endpoint that sends with it;
//! unbound slots are claimed by whichever endpoint sends first, subject to
//! per-source binding limits and unknown-id sweep detection. Local sources are
//! exempt from those limits.
//! Hosts reserve ids for players on other addresses, so UDP binding cannot be
//! restricted to the requester address; spoofed source rotation remains a
//! protocol-level limitation of V2.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::clock::Clock;
use crate::config::Settings;
use crate::local_ip::LocalIps;
use crate::protocol::v2::{CLIENT_ID_BOUND, Header, MAX_LOBBY_CLIENTS, MAX_V2_CLIENTS, MIN_LOBBY_CLIENTS};
use crate::protocol::{Endpoint, accounting_key};

use super::ping::PingState;
use super::{Action, Engine, MaintenanceFlag};

pub const MAX_REQUESTS_GLOBAL: usize = 1000;

// A shared IPv4 address or IPv6 /64 keeps one scan budget across its clients.
const MAX_UNKNOWN_IDS_PER_SOURCE: usize = 32;
// Overflow evicts an entry so new sources are still tracked without allowing
// forged sources to grow the table without bound.
const MAX_TRACKED_PROBE_SOURCES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct ScanProbe {
    last_id: u16,
    count: usize,
}

#[derive(Debug, Clone)]
struct Slot {
    bound: Option<Endpoint>,
    requester: Option<IpAddr>,
    requester_counted: bool,
    bound_counted: bool,
    last_seen_secs: u64,
}

impl Slot {
    fn reserved(now_secs: u64, requester: IpAddr, requester_counted: bool) -> Self {
        Self {
            bound: None,
            requester: Some(accounting_key(requester)),
            requester_counted,
            bound_counted: false,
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
    bound_per_source: HashMap<IpAddr, usize>,
    unknown_ids_by_source: HashMap<IpAddr, ScanProbe>,
    probe_table_saturated: bool,
    scan_window_start_secs: u64,
    scan_window_secs: u64,
    pings: PingState,
    local_ips: LocalIps,
}

impl V2Engine {
    pub fn new(settings: &Settings, maintenance: MaintenanceFlag, clock: Clock, local_ips: LocalIps) -> Self {
        let scan_window_start_secs = clock.now_secs();
        Self {
            clock,
            max_clients: settings.max_clients,
            ip_limit: settings.ip_limit,
            client_timeout_secs: settings.client_timeout,
            maintenance,
            slots: HashMap::with_capacity(settings.max_clients.min(65536)),
            slots_per_requester: HashMap::new(),
            bound_per_source: HashMap::new(),
            unknown_ids_by_source: HashMap::new(),
            probe_table_saturated: false,
            scan_window_start_secs,
            scan_window_secs: u64::from(settings.master_announce_interval.max(1)),
            pings: PingState::new(settings, local_ips.clone()),
            local_ips,
        }
    }

    #[cfg(test)]
    pub fn new_isolated(settings: &Settings, maintenance: MaintenanceFlag, clock: Clock) -> Self {
        Self::new(settings, maintenance, clock, LocalIps::default())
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

    fn per_source_capacity(&self) -> usize {
        self.ip_limit.max(MAX_LOBBY_CLIENTS as usize)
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
        let source = accounting_key(from.ip);
        let local_source = self.local_ips.is_local(from.ip);
        let source_capacity = self.per_source_capacity();
        if !local_source {
            self.rotate_scan_window(now);
        }
        let Some(slot) = self.slots.get_mut(&header.sender_id) else {
            if !local_source {
                self.note_unknown_sender_id(from.ip, header.sender_id, now);
            }
            return Action::None;
        };
        match slot.bound {
            None => {
                if !local_source {
                    let swept = match self.unknown_ids_by_source.get(&source) {
                        Some(probe) => probe.count > MAX_UNKNOWN_IDS_PER_SOURCE,
                        None => self.probe_table_saturated,
                    };
                    let bound_here = self.bound_per_source.get(&source).copied().unwrap_or(0);
                    if swept || bound_here >= source_capacity {
                        return Action::None;
                    }
                }
                slot.bound = Some(from);
                slot.bound_counted = !local_source;
                slot.last_seen_secs = now;
                if !local_source {
                    *self.bound_per_source.entry(source).or_insert(0) += 1;
                }
            }
            Some(bound) if bound == from => slot.last_seen_secs = now,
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
        let mut expired_bound_sources = Vec::new();
        for slot in self.slots.values() {
            if now_secs.saturating_sub(slot.last_seen_secs) >= timeout {
                if slot.requester_counted
                    && let Some(requester) = slot.requester
                {
                    expired_requesters.push(requester);
                }
                if slot.bound_counted
                    && let Some(bound) = slot.bound
                {
                    expired_bound_sources.push(accounting_key(bound.ip));
                }
            }
        }
        for requester in expired_requesters {
            self.decrement_requester(requester);
        }
        for source in expired_bound_sources {
            self.decrement_bound(source);
        }
        self.slots
            .retain(|_, slot| now_secs.saturating_sub(slot.last_seen_secs) < timeout);
        self.pings.rotate(now_secs);
        self.rotate_scan_window(now_secs);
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
    /// The data-plane control channel is closed or did not answer in time.
    Unavailable,
}

impl V2Engine {
    fn decrement_counter(counts: &mut HashMap<IpAddr, usize>, key: IpAddr) {
        if let Some(count) = counts.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&key);
            }
        }
    }

    fn decrement_requester(&mut self, requester: IpAddr) {
        Self::decrement_counter(&mut self.slots_per_requester, requester);
    }

    fn decrement_bound(&mut self, source: IpAddr) {
        Self::decrement_counter(&mut self.bound_per_source, source);
    }

    fn rotate_scan_window(&mut self, now_secs: u64) {
        if now_secs.saturating_sub(self.scan_window_start_secs) >= self.scan_window_secs {
            self.unknown_ids_by_source.clear();
            self.probe_table_saturated = false;
            self.scan_window_start_secs = now_secs;
        }
    }

    fn note_unknown_sender_id(&mut self, ip: IpAddr, sender_id: u16, now_secs: u64) {
        self.rotate_scan_window(now_secs);
        let source = accounting_key(ip);
        if let Some(probe) = self.unknown_ids_by_source.get_mut(&source) {
            if probe.last_id != sender_id && probe.count <= MAX_UNKNOWN_IDS_PER_SOURCE {
                probe.last_id = sender_id;
                probe.count += 1;
                if probe.count == MAX_UNKNOWN_IDS_PER_SOURCE + 1 {
                    tracing::warn!(
                        target: "cncnet_server::server",
                        source = %source,
                        "V2 source reached unknown sender ID limit; blocking unbound claims until next scan window."
                    );
                }
            }
        } else {
            if self.unknown_ids_by_source.len() >= MAX_TRACKED_PROBE_SOURCES {
                let victim = self
                    .unknown_ids_by_source
                    .iter()
                    .find(|(_, probe)| probe.count <= MAX_UNKNOWN_IDS_PER_SOURCE)
                    .map(|(source, _)| *source);
                let Some(victim) = victim else {
                    self.probe_table_saturated = true;
                    return;
                };
                self.unknown_ids_by_source.remove(&victim);
            }
            self.unknown_ids_by_source.insert(
                source,
                ScanProbe {
                    last_id: sender_id,
                    count: 1,
                },
            );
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
        let local_requester = self.local_ips.is_local(requester);
        let requester = accounting_key(requester);
        let held = self.slots_per_requester.get(&requester).copied().unwrap_or(0);
        // Each requester prefix may hold at most one game, or more when the
        // operator raises ip_limit. Reserving more slots is not allowed to
        // multiply that budget by the per-request batch size.
        if !local_requester && held + wanted > self.per_source_capacity() {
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
                    self.slots.insert(
                        candidate,
                        Slot::reserved(self.clock.now_secs(), requester, !local_requester),
                    );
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
            self.slots.insert(
                candidate,
                Slot::reserved(self.clock.now_secs(), requester, !local_requester),
            );
            ids.push(candidate as i32);
        }
        if !local_requester {
            *self.slots_per_requester.entry(requester).or_insert(0) += wanted;
        }
        Reservation::Granted(ids)
    }

    /// Removes a just-issued reservation when its HTTP caller already timed out.
    pub fn cancel_reservation(&mut self, ids: &[i32], requester: IpAddr) {
        let requester = accounting_key(requester);
        for &id in ids {
            let Ok(slot_id) = u16::try_from(id) else {
                continue;
            };
            let removable = self
                .slots
                .get(&slot_id)
                .is_some_and(|slot| slot.bound.is_none() && slot.requester == Some(requester));
            if removable
                && let Some(slot) = self.slots.remove(&slot_id)
                && slot.requester_counted
            {
                self.decrement_requester(requester);
            }
        }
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

    fn endpoint(s: &str, port: u16) -> Endpoint {
        Endpoint::new(s.parse().unwrap(), port)
    }

    fn v2_packet(sender: u16, receiver: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(4 + payload.len());
        packet.extend_from_slice(&sender.to_be_bytes());
        packet.extend_from_slice(&receiver.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn settings() -> Settings {
        Settings {
            max_clients: 200,
            ip_limit: 8,
            client_timeout: 60,
            master_announce_interval: 60,
            ..Settings::default()
        }
    }

    #[test]
    fn reserve_enforces_id_space_even_when_max_clients_is_larger() {
        let settings = Settings {
            max_clients: MAX_V2_CLIENTS + 128,
            ..Settings::default()
        };
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), Clock::new());
        engine.slots.clear();
        for id in 1..=MAX_V2_CLIENTS as u16 {
            engine
                .slots
                .insert(id, Slot::reserved(0, requester("127.0.0.1"), true));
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
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), Clock::new());
        engine.slots.clear();
        for id in 1..=(MAX_V2_CLIENTS - 3) as u16 {
            engine
                .slots
                .insert(id, Slot::reserved(0, requester("127.0.0.1"), true));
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
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), Clock::new());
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
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), Clock::new());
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
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), Clock::new());
        let v4 = requester("198.51.100.10");
        let mapped = requester("::ffff:198.51.100.10");
        assert!(matches!(engine.reserve(8, v4), Reservation::Granted(_)));
        assert!(matches!(engine.reserve(2, mapped), Reservation::RequesterLimit));
    }

    #[test]
    fn default_requester_capacity_is_one_game_not_ip_limit_times_eight() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let a = requester("198.51.100.10");
        assert!(matches!(engine.reserve(8, a), Reservation::Granted(ref ids) if ids.len() == 8));
        assert!(matches!(engine.reserve(2, a), Reservation::RequesterLimit));
        assert_eq!(engine.occupied(), 8);
    }

    #[test]
    fn four_requester_sources_cannot_fill_v2_capacity() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        for i in 0..4u8 {
            let source = IpAddr::from([198, 51, 100, 10 + i]);
            assert!(matches!(engine.reserve(8, source), Reservation::Granted(_)));
        }
        assert_eq!(engine.occupied(), 32);
        assert!(engine.occupied() < engine.max_clients.min(MAX_V2_CLIENTS));
        assert!(matches!(
            engine.reserve(8, requester("198.51.100.14")),
            Reservation::Granted(_)
        ));
        assert_eq!(engine.occupied(), 40);
    }

    #[test]
    fn unknown_id_sweep_blocks_unbound_claims_until_next_window() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let Reservation::Granted(ids) = engine.reserve(8, requester("198.51.100.10")) else {
            panic!("reservation failed");
        };
        let targets: Vec<u16> = ids.iter().map(|id| *id as u16).collect();
        let scanner = endpoint("203.0.113.99", 55555);

        let mut unknown_id = 30_000u16;
        let mut sent = 0usize;
        while sent < MAX_UNKNOWN_IDS_PER_SOURCE + 1 {
            if !targets.contains(&unknown_id) {
                engine.handle(&v2_packet(unknown_id, 0, b""), scanner, 0);
                sent += 1;
            }
            unknown_id += 1;
        }
        let probe = engine
            .unknown_ids_by_source
            .get(&accounting_key(scanner.ip))
            .expect("scanner should be tracked");
        assert_eq!(probe.count, MAX_UNKNOWN_IDS_PER_SOURCE + 1);

        for &target in &targets {
            engine.handle(&v2_packet(target, 0, b""), scanner, 1);
            assert!(
                engine.slots.get(&target).expect("slot").bound.is_none(),
                "blocked scanner must not claim {target}"
            );
        }

        let player = endpoint("198.51.100.20", 40000);
        engine.handle(&v2_packet(targets[0], 0, b""), player, 1);
        assert_eq!(engine.slots.get(&targets[0]).expect("slot").bound, Some(player));

        // The scan window is rotated by the same interval as the HTTP limit.
        engine.handle(&v2_packet(targets[1], 0, b""), scanner, 60);
        assert_eq!(engine.slots.get(&targets[1]).expect("slot").bound, Some(scanner));
    }

    #[test]
    fn repeating_one_stale_id_is_not_treated_as_a_sweep() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let Reservation::Granted(ids) = engine.reserve(2, requester("198.51.100.10")) else {
            panic!("reservation failed");
        };
        let target = ids[0] as u16;
        let player = endpoint("203.0.113.20", 40000);
        for _ in 0..500 {
            engine.handle(&v2_packet(29_000, 0, b""), player, 0);
        }
        assert_eq!(
            engine
                .unknown_ids_by_source
                .get(&accounting_key(player.ip))
                .expect("probe")
                .count,
            1
        );
        engine.handle(&v2_packet(target, 0, b""), player, 1);
        assert_eq!(engine.slots.get(&target).expect("slot").bound, Some(player));
    }

    #[test]
    fn one_source_cannot_bind_more_than_one_game_worth_of_slots() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let Reservation::Granted(first) = engine.reserve(8, requester("198.51.100.10")) else {
            panic!("first reservation failed");
        };
        let Reservation::Granted(second) = engine.reserve(8, requester("203.0.113.30")) else {
            panic!("second reservation failed");
        };
        let first: Vec<u16> = first.iter().map(|id| *id as u16).collect();
        let second: Vec<u16> = second.iter().map(|id| *id as u16).collect();
        let scanner = endpoint("192.0.2.99", 55555);

        for &id in first.iter().chain(second.iter()) {
            engine.handle(&v2_packet(id, 0, b""), scanner, 0);
        }
        for &id in &first {
            assert_eq!(engine.slots.get(&id).expect("slot").bound, Some(scanner));
        }
        for &id in &second {
            assert!(
                engine.slots.get(&id).expect("slot").bound.is_none(),
                "bound cap must reject slot {id}"
            );
        }
        let capacity = engine.per_source_capacity();
        assert_eq!(
            engine.bound_per_source.get(&accounting_key(scanner.ip)),
            Some(&capacity)
        );

        let player = endpoint("203.0.113.20", 40000);
        engine.handle(&v2_packet(second[0], 0, b""), player, 1);
        assert_eq!(engine.slots.get(&second[0]).expect("slot").bound, Some(player));
    }

    #[test]
    fn expiry_releases_requester_and_bound_source_accounting() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let owner = requester("198.51.100.10");
        let Reservation::Granted(ids) = engine.reserve(8, owner) else {
            panic!("reservation failed");
        };
        let scanner = endpoint("192.0.2.99", 55555);
        for &id in &ids {
            engine.handle(&v2_packet(id as u16, 0, b""), scanner, 0);
        }
        assert_eq!(engine.occupied(), 8);
        assert_eq!(engine.slots_per_requester.get(&accounting_key(owner)), Some(&8));
        assert_eq!(engine.bound_per_source.get(&accounting_key(scanner.ip)), Some(&8));

        assert_eq!(engine.expire(10_000), 0);
        assert!(engine.slots_per_requester.is_empty());
        assert!(engine.bound_per_source.is_empty());
        assert!(engine.unknown_ids_by_source.is_empty());
    }

    #[test]
    fn ipv6_prefix_shares_requester_and_bound_accounting() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let same_prefix_a = requester("2001:db8:1:2::1");
        let same_prefix_b = requester("2001:db8:1:2::2");
        let other_prefix = requester("2001:db8:1:3::1");
        let Reservation::Granted(first) = engine.reserve(8, same_prefix_a) else {
            panic!("first reservation failed");
        };
        assert!(matches!(
            engine.reserve(2, same_prefix_b),
            Reservation::RequesterLimit
        ));
        let Reservation::Granted(second) = engine.reserve(8, other_prefix) else {
            panic!("second reservation failed");
        };

        let first: Vec<u16> = first.iter().map(|id| *id as u16).collect();
        let second: Vec<u16> = second.iter().map(|id| *id as u16).collect();
        let client_a = endpoint("2001:db8:2:1::1", 40000);
        let client_b = endpoint("2001:db8:2:1::2", 40001);
        for &id in &first[..4] {
            engine.handle(&v2_packet(id, 0, b""), client_a, 0);
        }
        for &id in &first[4..] {
            engine.handle(&v2_packet(id, 0, b""), client_b, 0);
        }
        assert_eq!(
            engine.bound_per_source.get(&accounting_key(client_a.ip)),
            Some(&8)
        );

        // A third address in the same /64 cannot exceed the shared bound cap.
        let same_prefix_client = endpoint("2001:db8:2:1::3", 40002);
        engine.handle(&v2_packet(second[0], 0, b""), same_prefix_client, 1);
        assert!(engine.slots.get(&second[0]).expect("slot").bound.is_none());

        let other_prefix_client = endpoint("2001:db8:2:2::1", 40003);
        engine.handle(&v2_packet(second[0], 0, b""), other_prefix_client, 1);
        assert_eq!(
            engine.slots.get(&second[0]).expect("slot").bound,
            Some(other_prefix_client)
        );
    }

    #[test]
    fn ipv6_prefix_shares_unknown_id_scan_accounting() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let Reservation::Granted(ids) = engine.reserve(2, requester("198.51.100.10")) else {
            panic!("reservation failed");
        };
        let targets: Vec<u16> = ids.iter().map(|id| *id as u16).collect();
        let target = targets[0];
        let scanner_a = endpoint("2001:db8:9:1::1", 50001);
        let scanner_b = endpoint("2001:db8:9:1::2", 50002);
        let mut unknown_id = 30_000u16;
        let mut sent = 0usize;
        while sent <= MAX_UNKNOWN_IDS_PER_SOURCE {
            let index = sent;
            let scanner = if index.is_multiple_of(2) {
                scanner_a
            } else {
                scanner_b
            };
            if !targets.contains(&unknown_id) {
                engine.handle(&v2_packet(unknown_id, 0, b""), scanner, 0);
                sent += 1;
            }
            unknown_id = unknown_id.wrapping_add(1);
        }
        engine.handle(&v2_packet(target, 0, b""), scanner_b, 1);
        assert!(engine.slots.get(&target).expect("slot").bound.is_none());
        assert_eq!(
            engine
                .unknown_ids_by_source
                .get(&accounting_key(scanner_a.ip))
                .expect("shared probe")
                .count,
            MAX_UNKNOWN_IDS_PER_SOURCE + 1
        );
    }

    #[test]
    fn full_probe_table_still_tracks_new_sources() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let Reservation::Granted(ids) = engine.reserve(8, requester("198.51.100.10")) else {
            panic!("reservation failed");
        };
        let targets: Vec<u16> = ids.iter().map(|id| *id as u16).collect();
        for i in 0..MAX_TRACKED_PROBE_SOURCES {
            let ip = IpAddr::from([
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ]);
            engine
                .unknown_ids_by_source
                .insert(accounting_key(ip), ScanProbe { last_id: 0, count: 1 });
        }
        assert_eq!(engine.unknown_ids_by_source.len(), MAX_TRACKED_PROBE_SOURCES);

        let scanner = endpoint("203.0.113.99", 55555);
        let scanner_key = accounting_key(scanner.ip);
        let mut unknown_id = 30_000u16;
        let mut sent = 0usize;
        while sent < MAX_UNKNOWN_IDS_PER_SOURCE + 1 {
            if !targets.contains(&unknown_id) {
                engine.handle(&v2_packet(unknown_id, 0, b""), scanner, 0);
                sent += 1;
            }
            unknown_id += 1;
        }
        assert_eq!(engine.unknown_ids_by_source.len(), MAX_TRACKED_PROBE_SOURCES);
        assert_eq!(
            engine
                .unknown_ids_by_source
                .get(&scanner_key)
                .expect("new source must be tracked even when full")
                .count,
            MAX_UNKNOWN_IDS_PER_SOURCE + 1
        );
        for &target in &targets {
            engine.handle(&v2_packet(target, 0, b""), scanner, 1);
            assert!(engine.slots.get(&target).expect("slot").bound.is_none());
        }
    }

    #[test]
    fn blocked_sources_survive_probe_table_saturation() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let Reservation::Granted(ids) = engine.reserve(8, requester("198.51.100.10")) else {
            panic!("reservation failed");
        };
        let targets: Vec<u16> = ids.iter().map(|id| *id as u16).collect();
        let blocked_scanner = endpoint("203.0.113.99", 55555);
        let blocked_key = accounting_key(blocked_scanner.ip);
        for i in 0..MAX_TRACKED_PROBE_SOURCES {
            let key = if i == 0 {
                blocked_key
            } else {
                accounting_key(IpAddr::from([
                    10,
                    ((i >> 16) & 0xff) as u8,
                    ((i >> 8) & 0xff) as u8,
                    (i & 0xff) as u8,
                ]))
            };
            engine.unknown_ids_by_source.insert(
                key,
                ScanProbe {
                    last_id: 0,
                    count: MAX_UNKNOWN_IDS_PER_SOURCE + 1,
                },
            );
        }

        // Every entry is blocked, so a newcomer cannot evict one and must fail closed.
        let newcomer = endpoint("192.0.2.50", 44444);
        engine.handle(&v2_packet(30_000, 0, b""), newcomer, 0);
        assert!(engine.probe_table_saturated);
        assert!(
            !engine
                .unknown_ids_by_source
                .contains_key(&accounting_key(newcomer.ip))
        );
        assert!(engine.unknown_ids_by_source.contains_key(&blocked_key));

        engine.handle(&v2_packet(targets[0], 0, b""), blocked_scanner, 1);
        assert!(engine.slots.get(&targets[0]).expect("slot").bound.is_none());
        engine.handle(&v2_packet(targets[1], 0, b""), newcomer, 1);
        assert!(engine.slots.get(&targets[1]).expect("slot").bound.is_none());

        // The next scan window clears blocked and saturated state together.
        engine.handle(&v2_packet(targets[0], 0, b""), blocked_scanner, 60);
        assert_eq!(
            engine.slots.get(&targets[0]).expect("slot").bound,
            Some(blocked_scanner)
        );
        assert!(!engine.probe_table_saturated);
    }

    #[test]
    fn blocked_source_can_still_keepalive_bound_slot() {
        let mut engine = V2Engine::new_isolated(&settings(), MaintenanceFlag::new(), Clock::new());
        let Reservation::Granted(ids) = engine.reserve(8, requester("198.51.100.10")) else {
            panic!("reservation failed");
        };
        let targets: Vec<u16> = ids.iter().map(|id| *id as u16).collect();
        let scanner = endpoint("203.0.113.99", 55555);
        engine.handle(&v2_packet(targets[0], 0, b""), scanner, 0);
        assert_eq!(engine.slots.get(&targets[0]).expect("slot").bound, Some(scanner));

        let mut unknown_id = 30_000u16;
        let mut sent = 0usize;
        while sent < MAX_UNKNOWN_IDS_PER_SOURCE + 1 {
            if !targets.contains(&unknown_id) {
                engine.handle(&v2_packet(unknown_id, 0, b""), scanner, 1);
                sent += 1;
            }
            unknown_id += 1;
        }
        assert!(
            engine
                .unknown_ids_by_source
                .get(&accounting_key(scanner.ip))
                .expect("probe")
                .count
                > MAX_UNKNOWN_IDS_PER_SOURCE
        );

        engine.handle(&v2_packet(targets[0], 0, b""), scanner, 50);
        assert_eq!(engine.slots.get(&targets[0]).expect("slot").last_seen_secs, 50);
        assert_eq!(engine.slots.get(&targets[0]).expect("slot").bound, Some(scanner));
    }

    #[test]
    fn ip_limit_above_one_game_scales_source_caps() {
        let settings = Settings {
            ip_limit: 32,
            ..settings()
        };
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), Clock::new());
        let owner = requester("198.51.100.10");
        let mut owned = Vec::new();
        for _ in 0..4 {
            let Reservation::Granted(mut ids) = engine.reserve(8, owner) else {
                panic!("reservation failed");
            };
            owned.append(&mut ids);
        }
        assert_eq!(owned.len(), 32);
        assert!(matches!(engine.reserve(2, owner), Reservation::RequesterLimit));

        let scanner = endpoint("203.0.113.99", 55555);
        for &id in &owned {
            engine.handle(&v2_packet(id as u16, 0, b""), scanner, 0);
        }
        assert_eq!(
            engine.bound_per_source.get(&accounting_key(scanner.ip)),
            Some(&32)
        );

        let Reservation::Granted(extra) = engine.reserve(8, requester("198.51.100.11")) else {
            panic!("second reservation failed");
        };
        for &id in &extra {
            engine.handle(&v2_packet(id as u16, 0, b""), scanner, 1);
        }
        for &id in &extra {
            assert!(engine.slots.get(&(id as u16)).expect("slot").bound.is_none());
        }
        let other_source = endpoint("203.0.113.20", 40000);
        engine.handle(&v2_packet(extra[0] as u16, 0, b""), other_source, 2);
        assert_eq!(
            engine.slots.get(&(extra[0] as u16)).expect("slot").bound,
            Some(other_source)
        );
    }

    #[test]
    fn local_ip_is_exempt_from_v2_reservation_and_binding_limits() {
        let settings = Settings {
            max_clients: 200,
            ip_limit: 1,
            client_timeout: 60,
            ..Settings::default()
        };
        let local = requester("192.0.2.10");
        let mapped_local = requester("::ffff:192.0.2.10");
        let local_ips = LocalIps::from_ips([local, requester("127.0.0.1"), requester("::1")]);
        let mut engine = V2Engine::new(&settings, MaintenanceFlag::new(), Clock::new(), local_ips.clone());
        let local_endpoint = endpoint("192.0.2.10", 40000);
        let mapped_endpoint = endpoint("::ffff:192.0.2.10", 40001);
        engine.handle(&v2_packet(30_000, 0, b""), mapped_endpoint, 0);
        let mut local_ids = Vec::new();
        for requester_ip in [local, mapped_local, requester("127.0.0.1"), requester("::1")] {
            for _ in 0..3 {
                let Reservation::Granted(ids) = engine.reserve(8, requester_ip) else {
                    panic!("local requester must not hit the per-IP slot cap");
                };
                local_ids.extend(ids);
            }
            for &id in &local_ids {
                engine.handle(&v2_packet(id as u16, 0, b""), local_endpoint, 0);
            }
        }
        assert_eq!(local_ids.len(), 96);
        for &id in &local_ids {
            assert_eq!(
                engine.slots.get(&(id as u16)).expect("slot").bound,
                Some(local_endpoint)
            );
        }
        assert!(engine.slots_per_requester.is_empty());
        assert!(engine.bound_per_source.is_empty());

        let remote_endpoint = endpoint("203.0.113.20", 40002);
        let Reservation::Granted(ids) = engine.reserve(8, requester("203.0.113.20")) else {
            panic!("reservation failed");
        };
        for &id in &ids {
            engine.handle(&v2_packet(id as u16, 0, b""), remote_endpoint, 0);
        }
        assert_eq!(
            engine.bound_per_source.get(&accounting_key(remote_endpoint.ip)),
            Some(&8)
        );
        let mapped_local_endpoint = endpoint("::ffff:192.0.2.10", 40003);
        let Reservation::Granted(extra) = engine.reserve(8, local) else {
            panic!("reservation failed");
        };
        engine.handle(&v2_packet(extra[0] as u16, 0, b""), mapped_local_endpoint, 0);
        assert_eq!(
            engine.slots.get(&(extra[0] as u16)).expect("slot").bound,
            Some(mapped_local_endpoint)
        );
    }

    #[test]
    fn local_ip_unknown_id_probes_never_saturate_v2_scan_detection() {
        let settings = Settings {
            ip_limit: 1,
            ..settings()
        };
        let local = requester("192.0.2.10");
        let mut engine = V2Engine::new(
            &settings,
            MaintenanceFlag::new(),
            Clock::new(),
            LocalIps::from_ips([local, requester("127.0.0.1"), requester("::1")]),
        );
        let local_endpoint = endpoint("192.0.2.10", 40000);
        for unknown_id in (30_000u16..).take(MAX_UNKNOWN_IDS_PER_SOURCE * 2) {
            engine.handle(&v2_packet(unknown_id, 0, b""), local_endpoint, 0);
            engine.handle(
                &v2_packet(unknown_id, 0, b""),
                endpoint("::ffff:192.0.2.10", 40001),
                0,
            );
        }
        assert!(engine.unknown_ids_by_source.is_empty());
        assert!(!engine.probe_table_saturated);

        let Reservation::Granted(ids) = engine.reserve(8, local) else {
            panic!("local reservation failed");
        };
        for &id in &ids {
            engine.handle(&v2_packet(id as u16, 0, b""), local_endpoint, 0);
            assert_eq!(
                engine.slots.get(&(id as u16)).expect("slot").bound,
                Some(local_endpoint)
            );
        }
        assert_eq!(engine.claimed_count(), 8);

        let remote = requester("203.0.113.20");
        let Reservation::Granted(remote_ids) = engine.reserve(8, remote) else {
            panic!("remote reservation failed");
        };
        let scanner = endpoint("198.51.100.99", 55555);
        let mut unknown_id = 31_000u16;
        let mut sent = 0usize;
        while sent < MAX_UNKNOWN_IDS_PER_SOURCE + 1 {
            if !remote_ids.contains(&(unknown_id as i32)) {
                engine.handle(&v2_packet(unknown_id, 0, b""), scanner, 0);
                sent += 1;
            }
            unknown_id += 1;
        }
        for &id in &remote_ids {
            engine.handle(&v2_packet(id as u16, 0, b""), scanner, 1);
            assert!(
                engine.slots.get(&(id as u16)).expect("slot").bound.is_none(),
                "blocked remote scanner must not claim {id}"
            );
        }
        engine.handle(
            &v2_packet(remote_ids[0] as u16, 0, b""),
            endpoint("198.51.100.100", 55555),
            1,
        );
        assert!(
            engine
                .slots
                .get(&(remote_ids[0] as u16))
                .expect("slot")
                .bound
                .is_some()
        );
    }

    #[test]
    fn local_v2_lifecycle_does_not_decrement_same_64_remote_quotas() {
        let local = requester("2001:db8:1:2::1");
        let remote = requester("2001:db8:1:2::99");
        let settings = Settings {
            max_clients: 200,
            ip_limit: 1,
            client_timeout: 30,
            ..Settings::default()
        };
        let mut engine = V2Engine::new(
            &settings,
            MaintenanceFlag::new(),
            Clock::new(),
            LocalIps::from_ips([requester("127.0.0.1"), local]),
        );
        let local_endpoint = endpoint("2001:db8:1:2::1", 40000);
        let remote_endpoint = endpoint("2001:db8:1:2::99", 40001);

        // Local reservations are not counted; remote reservations in the same
        // /64 fill the requester quota.
        let Reservation::Granted(local_ids) = engine.reserve(8, local) else {
            panic!("local reservation failed");
        };
        assert!(engine.slots_per_requester.is_empty());
        let Reservation::Granted(remote_ids) = engine.reserve(8, remote) else {
            panic!("remote reservation failed");
        };
        assert_eq!(engine.slots_per_requester.get(&accounting_key(remote)), Some(&8));

        // Bind all local slots at t=0 and remote slots at t=110.
        for id in &local_ids {
            engine.handle(&v2_packet(*id as u16, 0, b""), local_endpoint, 0);
        }
        assert_eq!(engine.bound_per_source.get(&accounting_key(local)), None);
        for id in &remote_ids {
            engine.handle(&v2_packet(*id as u16, 0, b""), remote_endpoint, 110);
        }
        assert_eq!(engine.bound_per_source.get(&accounting_key(remote)), Some(&8));

        // Local slots expire; remote slots refreshed at t=110 remain.
        assert_eq!(engine.expire(131), 8);
        assert_eq!(engine.slots_per_requester.get(&accounting_key(remote)), Some(&8));
        assert_eq!(engine.bound_per_source.get(&accounting_key(remote)), Some(&8));

        // Cancelling a local reservation must not clear the remote quota.
        let Reservation::Granted(cancelled_local) = engine.reserve(8, local) else {
            panic!("local reservation failed");
        };
        engine.cancel_reservation(&cancelled_local, local);
        assert_eq!(engine.slots_per_requester.get(&accounting_key(remote)), Some(&8));
        assert_eq!(engine.bound_per_source.get(&accounting_key(remote)), Some(&8));
        assert!(matches!(engine.reserve(2, remote), Reservation::RequesterLimit));

        // Binding a local slot and expiring it must leave remote accounting intact.
        let Reservation::Granted(local_bound) = engine.reserve(8, local) else {
            panic!("local reservation failed");
        };
        let local_bound_id = local_bound[0] as u16;
        engine.handle(&v2_packet(local_bound_id, 0, b""), local_endpoint, 131);
        assert_eq!(engine.expire(132), 9);
        assert_eq!(engine.bound_per_source.get(&accounting_key(remote)), Some(&8));
        assert_eq!(engine.slots_per_requester.get(&accounting_key(remote)), Some(&8));
    }
}
