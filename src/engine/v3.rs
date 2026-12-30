//! V3 relay engine.
//!
//! Clients register implicitly by sending traffic with any non-zero `u32`
//! identifier. Per-IP limits key on the address alone; a known sender moving
//! endpoints must first time out and pass re-registration.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::config::Settings;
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
}

impl V3Engine {
    pub fn new(settings: &Settings, maintenance: MaintenanceFlag, now_secs: u64) -> Self {
        Self::with_limits(
            settings,
            maintenance,
            now_secs,
            settings.max_clients,
            settings.ip_limit,
            settings.client_timeout,
            Role::Relay,
        )
    }

    /// Matchmaking relays only client negotiation; it never handles maintenance commands.
    pub fn new_matchmaking(settings: &Settings, maintenance: MaintenanceFlag, now_secs: u64) -> Self {
        Self::with_limits(
            settings,
            maintenance,
            now_secs,
            settings.matchmaking_max_clients,
            settings.matchmaking_ip_limit,
            settings.matchmaking_client_timeout,
            Role::Matchmaking {
                max_relay_bytes: settings.matchmaking_max_relay_bytes,
            },
        )
    }

    fn with_limits(
        settings: &Settings,
        maintenance: MaintenanceFlag,
        now_secs: u64,
        max_clients: usize,
        ip_limit: usize,
        client_timeout_secs: u64,
        role: Role,
    ) -> Self {
        let password_digest = if settings.maintenance_password.is_empty() {
            None
        } else {
            use sha1::{Digest, Sha1};
            Some(Sha1::digest(settings.maintenance_password.as_bytes()).into())
        };
        Self {
            max_clients,
            ip_limit,
            client_timeout_secs,
            role,
            maintenance,
            sessions: HashMap::with_capacity(max_clients.min(65536)),
            per_ip: HashMap::new(),
            pings: PingState::new(settings),
            password_digest,
            last_command_secs: now_secs,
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

    fn admit(&mut self, endpoint: Endpoint, old: Option<Endpoint>) -> bool {
        let new_ip = accounting_key(endpoint.ip);
        let old_ip = old.map(|old_endpoint| accounting_key(old_endpoint.ip));
        if old_ip == Some(new_ip) {
            return true;
        }
        if self.count_for(new_ip) >= self.ip_limit {
            return false;
        }
        self.increment(new_ip);
        if let Some(old_ip) = old_ip {
            self.decrement(old_ip);
        }
        true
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
                    let timed_out = now.saturating_sub(session.last_seen_secs) >= self.client_timeout_secs;
                    if !timed_out || self.maintenance.load() || !self.admit(from, Some(old_endpoint)) {
                        return Action::None;
                    }
                    let session = self.sessions.get_mut(&sender_id).expect("present");
                    session.endpoint = from;
                    session.last_seen_secs = now;
                }
            }
            None => {
                if self.sessions.len() >= self.max_clients
                    || self.maintenance.load()
                    || !self.admit(from, None)
                {
                    return Action::None;
                }
                self.sessions.insert(
                    sender_id,
                    Session {
                        endpoint: from,
                        last_seen_secs: now,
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
            if expired {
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
