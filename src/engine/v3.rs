//! V3 relay engine.
//!
//! Clients register implicitly by sending traffic with any non-zero `u32`
//! identifier. Per-endpoint limits key on `ip:port`; a known sender moving
//! endpoints must first time out and pass re-registration.

use std::collections::HashMap;

use crate::config::Settings;
use crate::protocol::Endpoint;
use crate::protocol::v3::{COMMAND_DIGEST_LEN, Command, CommandFrame, Header, is_self_send};

use super::ping::PingState;
use super::{Action, Engine, MaintenanceFlag};

#[derive(Debug, Clone)]
struct Session {
    endpoint: Endpoint,
    last_seen_secs: u64,
}

pub struct V3Engine {
    max_clients: usize,
    ip_limit: u32,
    client_timeout_secs: u64,
    maintenance: MaintenanceFlag,
    sessions: HashMap<u32, Session>,
    per_endpoint: HashMap<Endpoint, u32>,
    pings: PingState,
    password_digest: Option<[u8; COMMAND_DIGEST_LEN]>,
    last_command_secs: u64,
}

impl V3Engine {
    pub fn new(settings: &Settings, maintenance: MaintenanceFlag, now_secs: u64) -> Self {
        let password_digest = if settings.maintenance_password.is_empty() {
            None
        } else {
            use sha1::{Digest, Sha1};
            Some(Sha1::digest(settings.maintenance_password.as_bytes()).into())
        };
        Self {
            max_clients: settings.max_clients,
            ip_limit: settings.ip_limit as u32,
            client_timeout_secs: settings.client_timeout,
            maintenance,
            sessions: HashMap::with_capacity(settings.max_clients.min(65536)),
            per_endpoint: HashMap::new(),
            pings: PingState::new(settings),
            password_digest,
            last_command_secs: now_secs,
        }
    }

    #[inline]
    fn count_for(&self, endpoint: &Endpoint) -> u32 {
        self.per_endpoint.get(endpoint).copied().unwrap_or(0)
    }

    fn increment(&mut self, endpoint: Endpoint) {
        *self.per_endpoint.entry(endpoint).or_insert(0) += 1;
    }

    fn decrement(&mut self, endpoint: Endpoint) {
        if let Some(count) = self.per_endpoint.get_mut(&endpoint) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_endpoint.remove(&endpoint);
            }
        }
    }

    fn admit(&mut self, endpoint: Endpoint, old: Option<Endpoint>) -> bool {
        if self.count_for(&endpoint) >= self.ip_limit {
            return false;
        }
        self.increment(endpoint);
        if let Some(old_endpoint) = old
            && old_endpoint != endpoint
        {
            self.decrement(old_endpoint);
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
            tracing::warn!(target: "cncnet_tunnel::server", "Invalid Maintenance mode request");
            return;
        }
        if let Some(Command::Maintenance) = frame.command {
            let enabled = self.maintenance.toggle();
            tracing::warn!(target: "cncnet_tunnel::server", maintenance = enabled, "Maintenance mode changed");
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
            if receiver_id == u32::MAX
                && let Some(frame) = CommandFrame::parse(buf)
            {
                self.execute_command(&frame, now_secs);
            }
            if receiver_id == 0
                && PingState::matches(buf, sender_id, receiver_id)
                && let Some(len) = self.pings.try_accept(from.ip, from.port)
            {
                return Action::Echo(len);
            }
            return Action::None;
        }

        if is_self_send(sender_id, receiver_id) || !from.is_usable() {
            return Action::None;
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
        let mut expired_endpoints = Vec::new();
        self.sessions.retain(|_, session| {
            let expired = now_secs.saturating_sub(session.last_seen_secs) >= timeout;
            if expired {
                expired_endpoints.push(session.endpoint);
            }
            !expired
        });
        for endpoint in expired_endpoints {
            self.decrement(endpoint);
        }
        self.pings.reset();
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
