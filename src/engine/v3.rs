//! V3 relay engine.
//!
//! Clients register implicitly by sending traffic with any non-zero `u32`
//! identifier. Per-IP limits key on the address alone and skip local sources;
//! a known sender moving endpoints must first time out and pass
//! re-registration.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::Settings;
use crate::local_ip::LocalIps;
use crate::protocol::v3::{
    COMMAND_DIGEST_LEN, COMMAND_RECEIVER_ID, Command, CommandFrame, Header, is_negotiation_packet,
    is_self_send,
};
use crate::protocol::{Endpoint, accounting_key};

use super::ping::PingState;
use super::{Action, Engine, MaintenanceFlag};

#[derive(Debug, Clone)]
struct Session {
    endpoint: Endpoint,
    last_seen_secs: u64,
    counted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Relay,
    Matchmaking { max_relay_bytes: usize },
}

pub struct V3Engine {
    max_clients: usize,
    ip_limit: usize,
    client_timeout_secs: u64,
    role: Role,
    maintenance: MaintenanceFlag,
    sessions: HashMap<u32, Session>,
    per_ip: HashMap<IpAddr, usize>,
    pings: PingState,
    password_digest: Option<[u8; COMMAND_DIGEST_LEN]>,
    last_command_secs: u64,
    local_ips: LocalIps,
}

struct Limits {
    max_clients: usize,
    ip_limit: usize,
    client_timeout_secs: u64,
    role: Role,
}

impl V3Engine {
    pub fn new(
        settings: &Settings,
        maintenance: MaintenanceFlag,
        now_secs: u64,
        local_ips: LocalIps,
    ) -> Self {
        Self::with_limits(
            settings,
            maintenance,
            now_secs,
            local_ips,
            Limits {
                max_clients: settings.max_clients,
                ip_limit: settings.ip_limit,
                client_timeout_secs: settings.client_timeout,
                role: Role::Relay,
            },
        )
    }

    /// Matchmaking relays only client negotiation; it never handles maintenance commands.
    pub fn new_matchmaking(
        settings: &Settings,
        maintenance: MaintenanceFlag,
        now_secs: u64,
        local_ips: LocalIps,
    ) -> Self {
        Self::with_limits(
            settings,
            maintenance,
            now_secs,
            local_ips,
            Limits {
                max_clients: settings.matchmaking_max_clients,
                ip_limit: settings.matchmaking_ip_limit,
                client_timeout_secs: settings.matchmaking_client_timeout,
                role: Role::Matchmaking {
                    max_relay_bytes: settings.matchmaking_max_relay_bytes,
                },
            },
        )
    }

    fn with_limits(
        settings: &Settings,
        maintenance: MaintenanceFlag,
        now_secs: u64,
        local_ips: LocalIps,
        limits: Limits,
    ) -> Self {
        let password_digest = if settings.maintenance_password.is_empty() {
            None
        } else {
            use sha1::{Digest, Sha1};
            Some(Sha1::digest(settings.maintenance_password.as_bytes()).into())
        };
        Self {
            max_clients: limits.max_clients,
            ip_limit: limits.ip_limit,
            client_timeout_secs: limits.client_timeout_secs,
            role: limits.role,
            maintenance,
            sessions: HashMap::with_capacity(limits.max_clients.min(65536)),
            per_ip: HashMap::new(),
            pings: PingState::new(settings, local_ips.clone()),
            password_digest,
            last_command_secs: now_secs,
            local_ips,
        }
    }

    #[inline]
    fn count_for(&self, ip: IpAddr) -> usize {
        self.per_ip.get(&ip).copied().unwrap_or(0)
    }

    fn increment(&mut self, ip: IpAddr) {
        *self.per_ip.entry(ip).or_insert(0) += 1;
    }

    fn decrement(&mut self, ip: IpAddr) {
        if let Some(count) = self.per_ip.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_ip.remove(&ip);
            }
        }
    }

    /// Returns whether the new endpoint is counted against `per_ip`, or `None`
    /// when the per-IP limit rejects it. `old` carries the previous endpoint
    /// and whether that session was counted.
    fn admit(&mut self, endpoint: Endpoint, old: Option<(Endpoint, bool)>) -> Option<bool> {
        let local = self.local_ips.is_local(endpoint.ip);
        let new_ip = accounting_key(endpoint.ip);
        let old = old.map(|(old_endpoint, counted)| (accounting_key(old_endpoint.ip), counted));
        if local {
            if let Some((old_ip, true)) = old {
                self.decrement(old_ip);
            }
            return Some(false);
        }
        let already_counted = matches!(old, Some((old_ip, true)) if old_ip == new_ip);
        if !already_counted && self.count_for(new_ip) >= self.ip_limit {
            return None;
        }
        if already_counted {
            return Some(true);
        }
        self.increment(new_ip);
        if let Some((old_ip, true)) = old {
            self.decrement(old_ip);
        }
        Some(true)
    }

    fn execute_command(&mut self, frame: &CommandFrame<'_>, now_secs: u64) {
        let Some(expected) = self.password_digest.as_ref() else {
            return;
        };
        if now_secs.saturating_sub(self.last_command_secs) < 60 {
            return;
        }
        self.last_command_secs = now_secs;
        if !constant_time_eq(frame.digest, expected) {
            tracing::warn!(target: "cncnet_server::server", "Invalid Maintenance mode request");
            return;
        }
        if let Some(Command::Maintenance) = frame.command {
            let enabled = self.maintenance.toggle();
            tracing::warn!(target: "cncnet_server::server", maintenance = enabled, "Maintenance mode changed");
        }
    }
}

impl Engine for V3Engine {
    #[inline]
    fn handle(&mut self, buf: &[u8], from: Endpoint, now_secs: u64) -> Action {
        let Some(header) = Header::parse(buf) else {
            return Action::None;
        };
        let sender_id = header.sender_id;
        let receiver_id = header.receiver_id;

        if sender_id == 0 {
            if matches!(self.role, Role::Matchmaking { .. }) {
                if receiver_id == 0
                    && PingState::matches(buf, sender_id, receiver_id)
                    && let Some(len) = self.pings.try_accept(from.ip, now_secs)
                {
                    return Action::Echo(len);
                }
                return Action::None;
            }
            if receiver_id == u32::MAX
                && let Some(frame) = CommandFrame::parse(buf)
            {
                self.execute_command(&frame, now_secs);
            }
            if receiver_id == 0
                && PingState::matches(buf, sender_id, receiver_id)
                && let Some(len) = self.pings.try_accept(from.ip, now_secs)
            {
                return Action::Echo(len);
            }
            return Action::None;
        }

        if is_self_send(sender_id, receiver_id) || !from.is_usable() {
            return Action::None;
        }

        if let Role::Matchmaking { max_relay_bytes } = self.role {
            let valid = if receiver_id == COMMAND_RECEIVER_ID {
                false
            } else if receiver_id == 0 {
                buf.len() == crate::config::V3_HEADER_LEN
            } else {
                is_negotiation_packet(buf, max_relay_bytes)
            };
            if !valid {
                return Action::None;
            }
        }

        let now = now_secs;
        match self.sessions.get_mut(&sender_id) {
            Some(session) => {
                if session.endpoint == from {
                    session.last_seen_secs = now;
                } else {
                    let old_endpoint = session.endpoint;
                    let old_counted = session.counted;
                    let timed_out = now.saturating_sub(session.last_seen_secs) >= self.client_timeout_secs;
                    if !timed_out || self.maintenance.load() {
                        return Action::None;
                    }
                    let Some(counted) = self.admit(from, Some((old_endpoint, old_counted))) else {
                        return Action::None;
                    };
                    let session = self.sessions.get_mut(&sender_id).expect("present");
                    session.endpoint = from;
                    session.last_seen_secs = now;
                    session.counted = counted;
                }
            }
            None => {
                if self.sessions.len() >= self.max_clients || self.maintenance.load() {
                    return Action::None;
                }
                let Some(counted) = self.admit(from, None) else {
                    return Action::None;
                };
                self.sessions.insert(
                    sender_id,
                    Session {
                        endpoint: from,
                        last_seen_secs: now,
                        counted,
                    },
                );
            }
        }

        match self.sessions.get(&receiver_id) {
            Some(receiver) if receiver.endpoint != from => Action::Forward(receiver.endpoint),
            _ => Action::None,
        }
    }

    fn client_count(&self) -> usize {
        self.sessions.len()
    }

    fn expire(&mut self, now_secs: u64) -> usize {
        let timeout = self.client_timeout_secs;
        let mut expired_ips = Vec::new();
        self.sessions.retain(|_, session| {
            let expired = now_secs.saturating_sub(session.last_seen_secs) >= timeout;
            if expired && session.counted {
                expired_ips.push(accounting_key(session.endpoint.ip));
            }
            !expired
        });
        for ip in expired_ips {
            self.decrement(ip);
        }
        self.pings.rotate(now_secs);
        self.sessions.len()
    }
}

#[inline]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

const _: () = assert!(8 == crate::config::V3_HEADER_LEN);
const _: () = assert!(
    super::super::protocol::v3::COMMAND_DIGEST_OFFSET + COMMAND_DIGEST_LEN == crate::config::V3_COMMAND_LEN
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_ip::LocalIps;

    fn v3_packet(sender: u32, receiver: u32, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(8 + payload.len());
        packet.extend_from_slice(&sender.to_le_bytes());
        packet.extend_from_slice(&receiver.to_le_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn settings(max_clients: usize, ip_limit: usize, timeout: u64) -> Settings {
        Settings {
            max_clients,
            ip_limit,
            client_timeout: timeout,
            matchmaking_max_clients: max_clients,
            matchmaking_ip_limit: ip_limit,
            matchmaking_client_timeout: timeout,
            ..Settings::default()
        }
    }

    #[test]
    fn local_ip_is_exempt_from_v3_and_v4_ip_limits_but_capacity_still_applies() {
        let local_ips = LocalIps::from_ips([
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
            "2001:db8:1:2::1".parse().unwrap(),
        ]);
        let settings = settings(6, 1, 60);
        let mut relay = V3Engine::new(&settings, MaintenanceFlag::new(), 0, local_ips.clone());
        let mut matchmaking =
            V3Engine::new_matchmaking(&settings, MaintenanceFlag::new(), 0, local_ips.clone());

        for engine in [&mut relay, &mut matchmaking] {
            let local_endpoints = [
                "192.0.2.10:40000",
                "192.0.2.10:40001",
                "192.0.2.10:40002",
                "[::ffff:192.0.2.10]:40003",
                "[2001:db8:1:2::1]:40004",
                "[2001:db8:1:2::1]:40005",
            ];
            for (index, endpoint) in local_endpoints.iter().enumerate() {
                let from = Endpoint::from_socket_addr(endpoint.parse().unwrap());
                assert_eq!(
                    engine.handle(&v3_packet(index as u32 + 1, 0, &[]), from, 0),
                    Action::None
                );
                assert_eq!(engine.client_count(), index + 1);
            }
            assert!(engine.per_ip.is_empty());

            // Local sources still share the server-wide client capacity.
            let seventh = Endpoint::from_socket_addr("192.0.2.10:40006".parse().unwrap());
            assert_eq!(engine.handle(&v3_packet(7, 0, &[]), seventh, 0), Action::None);
            assert_eq!(engine.client_count(), 6);

            // After local sessions expire, remote per-IP limits still apply.
            assert_eq!(engine.expire(60), 0);
            let remote_a = Endpoint::from_socket_addr("203.0.113.20:41000".parse().unwrap());
            let remote_b = Endpoint::from_socket_addr("203.0.113.20:41001".parse().unwrap());
            engine.handle(&v3_packet(8, 0, &[]), remote_a, 60);
            engine.handle(&v3_packet(9, 0, &[]), remote_b, 60);
            assert_eq!(engine.client_count(), 1);
            assert_eq!(engine.count_for(accounting_key(remote_a.ip)), 1);

            for index in 0..5u32 {
                let local =
                    Endpoint::from_socket_addr(format!("192.0.2.10:{}", 42000 + index).parse().unwrap());
                engine.handle(&v3_packet(100 + index, 0, &[]), local, 60);
            }
            assert_eq!(engine.client_count(), 6);
            assert!(
                !engine
                    .per_ip
                    .contains_key(&accounting_key("192.0.2.10".parse().unwrap()))
            );
        }
    }

    #[test]
    fn local_v3_lifecycle_and_handoff_keep_same_64_remote_quota() {
        let local_ips = LocalIps::from_ips([
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "2001:db8:1:2::1".parse().unwrap(),
        ]);
        let settings = settings(10, 2, 30);
        let mut engine = V3Engine::new(&settings, MaintenanceFlag::new(), 0, local_ips);

        let local = Endpoint::from_socket_addr("[2001:db8:1:2::1]:40000".parse().unwrap());
        let remote_a = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40001".parse().unwrap());
        let remote_b = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40002".parse().unwrap());
        let remote_c = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40003".parse().unwrap());
        assert_eq!(engine.handle(&v3_packet(1, 0, &[]), local, 0), Action::None);
        assert!(engine.per_ip.is_empty());
        assert_eq!(engine.handle(&v3_packet(2, 0, &[]), remote_a, 10), Action::None);
        assert_eq!(engine.handle(&v3_packet(3, 0, &[]), remote_b, 10), Action::None);
        assert_eq!(engine.count_for(accounting_key(remote_a.ip)), 2);
        assert_eq!(engine.handle(&v3_packet(4, 0, &[]), remote_c, 10), Action::None);
        assert_eq!(engine.client_count(), 3);

        // Expiring the local session must not release the remote /64 quota.
        assert_eq!(engine.expire(31), 2);
        assert_eq!(engine.client_count(), 2);
        assert_eq!(engine.count_for(accounting_key(remote_a.ip)), 2);
        assert_eq!(engine.handle(&v3_packet(4, 0, &[]), remote_c, 31), Action::None);
        assert_eq!(engine.client_count(), 2);

        // After all remote sessions expire, a local -> remote handoff of an
        // expired same-ID session must consume one remote quota slot.
        assert_eq!(engine.expire(70), 0);
        let local_handoff = Endpoint::from_socket_addr("[2001:db8:1:2::1]:40100".parse().unwrap());
        let remote_handoff = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40101".parse().unwrap());
        let another_remote = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40102".parse().unwrap());
        assert_eq!(
            engine.handle(&v3_packet(20, 0, &[]), local_handoff, 71),
            Action::None
        );
        assert!(engine.per_ip.is_empty());
        assert_eq!(
            engine.handle(&v3_packet(20, 0, &[]), remote_handoff, 101),
            Action::None
        );
        assert_eq!(engine.client_count(), 1);
        assert_eq!(engine.count_for(accounting_key(remote_handoff.ip)), 1);
        assert_eq!(
            engine.handle(&v3_packet(21, 0, &[]), another_remote, 101),
            Action::None
        );
        assert_eq!(engine.count_for(accounting_key(remote_handoff.ip)), 2);
        assert_eq!(
            engine.handle(&v3_packet(22, 0, &[]), remote_handoff, 101),
            Action::None
        );
        assert_eq!(engine.client_count(), 2);
    }

    #[test]
    fn local_v3_handoff_to_remote_counts_the_remote_session() {
        let local_ips = LocalIps::from_ips([
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "2001:db8:1:2::1".parse().unwrap(),
        ]);
        let settings = settings(10, 2, 30);
        let mut engine = V3Engine::new(&settings, MaintenanceFlag::new(), 0, local_ips);
        let local = Endpoint::from_socket_addr("[2001:db8:1:2::1]:40000".parse().unwrap());
        let remote_a = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40001".parse().unwrap());
        let remote_b = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40002".parse().unwrap());
        let remote_c = Endpoint::from_socket_addr("[2001:db8:1:2::99]:40003".parse().unwrap());
        assert_eq!(engine.handle(&v3_packet(1, 0, &[]), local, 0), Action::None);
        assert_eq!(engine.handle(&v3_packet(1, 0, &[]), remote_a, 30), Action::None);
        assert_eq!(engine.count_for(accounting_key(remote_a.ip)), 1);
        assert_eq!(engine.handle(&v3_packet(2, 0, &[]), remote_b, 30), Action::None);
        assert_eq!(engine.handle(&v3_packet(3, 0, &[]), remote_c, 30), Action::None);
        assert_eq!(engine.count_for(accounting_key(remote_a.ip)), 2);
    }

    #[test]
    fn local_ip_is_exempt_from_v3_and_v4_ping_quotas() {
        let local_ips = LocalIps::from_ips([
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
        ]);
        let settings = Settings {
            max_pings_per_ip: 1,
            max_pings_global: 1,
            matchmaking_ip_limit: 1,
            ..settings(10, 1, 60)
        };
        let mut relay = V3Engine::new(&settings, MaintenanceFlag::new(), 0, local_ips.clone());
        let mut matchmaking = V3Engine::new_matchmaking(&settings, MaintenanceFlag::new(), 0, local_ips);
        for engine in [&mut relay, &mut matchmaking] {
            let ping = v3_packet(0, 0, &[0u8; 42]);
            for _ in 0..50 {
                for source in ["192.0.2.10:40000", "[::ffff:192.0.2.10]:40001", "[::1]:40002"] {
                    let from = Endpoint::from_socket_addr(source.parse().unwrap());
                    assert_eq!(engine.handle(&ping, from, 0), Action::Echo(12));
                }
            }
            assert_eq!(engine.pings.global_count(), 0);
            let remote = Endpoint::from_socket_addr("203.0.113.20:41000".parse().unwrap());
            assert_eq!(engine.handle(&ping, remote, 0), Action::Echo(12));
            assert_eq!(engine.handle(&ping, remote, 0), Action::None);
            let local = Endpoint::from_socket_addr("192.0.2.10:40000".parse().unwrap());
            assert_eq!(engine.handle(&ping, local, 0), Action::Echo(12));
        }
    }
}
