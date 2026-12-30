//! CnCNet tunnel server.

pub mod cli;
pub mod clock;
pub mod config;
pub mod engine;
pub mod heartbeat;
pub mod host;
pub mod http;
pub mod local_ip;
pub mod logging;
pub mod protocol;
pub mod server;
pub mod stun;
pub mod transport;

pub use config::Settings;

#[cfg(test)]
mod in_memory_backend {
    //! In-memory datagram backend for exercising `DataPlaneLoop`.
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io;
    use std::net::SocketAddr;
    use std::rc::Rc;
    use std::time::Duration;

    use crate::clock::Clock;
    use crate::config::Settings;
    use crate::engine::MaintenanceFlag;
    use crate::engine::v2::V2Engine;
    use crate::engine::v3::V3Engine;
    use crate::server::DataPlaneLoop;
    use crate::transport::{BatchStats, DatagramIo, RecvBatch, SendBatch};

    #[derive(Default)]
    pub struct Wire {
        pub inbound: VecDeque<(SocketAddr, Vec<u8>)>,
        pub outbound: Vec<(SocketAddr, Vec<u8>)>,
        pub send_limit: Option<usize>,
        pub fail_next_send: bool,
        pub fail_sends_after_bytes: Option<usize>,
        pub send_calls: usize,
        pub ipv4_only: bool,
    }

    #[derive(Clone, Default)]
    pub struct FakeIo(pub Rc<RefCell<Wire>>);

    impl FakeIo {
        pub fn ipv4_only() -> Self {
            let io = Self::default();
            io.0.borrow_mut().ipv4_only = true;
            io
        }

        pub fn new() -> Self {
            Self::default()
        }

        pub fn push_in(&self, from: &str, data: &[u8]) {
            let addr: SocketAddr = from.parse().expect("socket address");
            self.0.borrow_mut().inbound.push_back((addr, data.to_vec()));
        }

        pub fn outbound(&self) -> Vec<(SocketAddr, Vec<u8>)> {
            self.0.borrow().outbound.clone()
        }

        pub fn take_outbound(&self) -> Vec<(SocketAddr, Vec<u8>)> {
            let mut wire = self.0.borrow_mut();
            std::mem::take(&mut wire.outbound)
        }
    }

    impl DatagramIo for FakeIo {
        fn poll(&mut self, _timeout: Duration) -> io::Result<()> {
            Ok(())
        }

        fn recv_batch(&mut self, rx: &mut RecvBatch) -> io::Result<usize> {
            let mut wire = self.0.borrow_mut();
            let mut count = 0;
            while count < rx.capacity() {
                let Some((from, data)) = wire.inbound.pop_front() else {
                    break;
                };
                let slot = rx.slot_mut(count);
                let copied = data.len().min(slot.len());
                slot[..copied].copy_from_slice(&data[..copied]);
                rx.set_len(count, copied);
                rx.set_address(count, from);
                count += 1;
            }
            if count == 0 {
                Err(io::Error::new(io::ErrorKind::WouldBlock, "no datagrams"))
            } else {
                Ok(count)
            }
        }

        fn is_dual_stack(&self) -> bool {
            !self.0.borrow().ipv4_only
        }

        fn send_batch(&mut self, tx: &mut SendBatch) -> io::Result<usize> {
            let mut wire = self.0.borrow_mut();
            wire.send_calls += 1;
            if wire.fail_next_send {
                wire.fail_next_send = false;
                return Err(io::Error::other("injected failure"));
            }
            if let Some(limit) = wire.fail_sends_after_bytes {
                let tx_bytes: usize = (0..tx.len()).map(|i| tx.get(i).0.len()).sum();
                if tx_bytes > limit {
                    return Err(io::Error::other("injected send failure"));
                }
            }
            let allowed = wire.send_limit.unwrap_or(usize::MAX).min(tx.len());
            let mut record = Vec::with_capacity(allowed);
            for i in 0..allowed {
                let (payload, target) = tx.get(i);
                record.push((target, payload.to_vec()));
            }
            wire.outbound.extend(record);
            tx.consume(allowed);
            Ok(allowed)
        }
    }

    pub fn v3_settings() -> Settings {
        Settings {
            name: "unit".to_string(),
            max_clients: 8,
            ip_limit: 8,
            client_timeout: 60,
            max_packet_size: 2048,
            max_pings_global: 1024,
            max_pings_per_ip: 20,
            maintenance_password: String::new(),
            ..Settings::default()
        }
    }

    pub fn v3_loop(io: FakeIo) -> DataPlaneLoop<V3Engine, FakeIo> {
        let (plane, _) = v3_loop_with_settings(io, v3_settings());
        plane
    }

    pub fn v4_loop(io: FakeIo) -> DataPlaneLoop<V3Engine, FakeIo> {
        let settings = v3_settings();
        v4_loop_with_settings(io, settings)
    }

    pub fn v4_loop_with_settings(io: FakeIo, settings: Settings) -> DataPlaneLoop<V3Engine, FakeIo> {
        let clock = Clock::new();
        let maintenance = MaintenanceFlag::new();
        let local_ips = crate::local_ip::LocalIps::default();
        let engine = V3Engine::new_matchmaking(&settings, maintenance.clone(), clock.now_secs(), local_ips);
        DataPlaneLoop::new(engine, clock, settings.max_packet_size, move |_, _| Ok(io)).expect("loop")
    }

    pub fn v3_loop_with_settings(
        io: FakeIo,
        settings: Settings,
    ) -> (DataPlaneLoop<V3Engine, FakeIo>, MaintenanceFlag) {
        let clock = Clock::new();
        let maintenance = MaintenanceFlag::new();
        let local_ips = crate::local_ip::LocalIps::default();
        let engine = V3Engine::new(&settings, maintenance.clone(), Clock::new().now_secs(), local_ips);
        let plane =
            DataPlaneLoop::new(engine, clock, settings.max_packet_size, move |_, _| Ok(io)).expect("loop");
        (plane, maintenance)
    }

    pub fn v2_loop(io: FakeIo) -> DataPlaneLoop<V2Engine, FakeIo> {
        let settings = Settings {
            maintenance_password: "pw".to_string(),
            ..v3_settings()
        };
        let clock = Clock::new();
        let engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), clock);
        DataPlaneLoop::new(engine, clock, settings.max_packet_size, move |_, _| Ok(io)).expect("loop")
    }

    pub fn feed<E: crate::engine::Engine>(
        plane: &mut DataPlaneLoop<E, FakeIo>,
        io: &FakeIo,
        from: &str,
        data: &[u8],
    ) -> BatchStats {
        io.push_in(from, data);
        plane.step(Duration::from_millis(0)).expect("step")
    }
}

#[cfg(test)]
mod data_plane_tests {
    use super::in_memory_backend::{
        FakeIo, feed, v2_loop, v3_loop, v3_loop_with_settings, v3_settings, v4_loop, v4_loop_with_settings,
    };
    use crate::config::Settings;
    use crate::engine::Engine;
    use crate::engine::v2::Reservation;
    use std::net::SocketAddr;

    const A: &str = "198.51.100.10:40000";
    const B: &str = "203.0.113.20:40001";

    fn addr(s: &str) -> SocketAddr {
        s.parse().expect("socket address")
    }

    fn mapped(s: &str) -> SocketAddr {
        crate::server::socket_addr(crate::protocol::Endpoint::from_socket_addr(addr(s)))
    }

    fn plain(s: &str) -> SocketAddr {
        addr(s)
    }

    fn v3(sender: u32, receiver: u32, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(8 + payload.len());
        packet.extend_from_slice(&sender.to_le_bytes());
        packet.extend_from_slice(&receiver.to_le_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn v2(sender: u16, receiver: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(4 + payload.len());
        packet.extend_from_slice(&sender.to_be_bytes());
        packet.extend_from_slice(&receiver.to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    }

    fn maintenance_command(digest: &[u8; 20]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(29);
        packet.extend_from_slice(&0u32.to_le_bytes());
        packet.extend_from_slice(&u32::MAX.to_le_bytes());
        packet.push(0);
        packet.extend_from_slice(digest);
        packet
    }

    fn negotiation(sender: u32, receiver: u32, packet_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(15 + payload.len());
        packet.extend_from_slice(&sender.to_le_bytes());
        packet.extend_from_slice(&receiver.to_le_bytes());
        packet.extend_from_slice(b"CNCNET");
        packet.push(packet_type);
        packet.extend_from_slice(payload);
        packet
    }

    fn engine_expire<E: Engine>(plane: &mut crate::server::DataPlaneLoop<E, FakeIo>, now_secs: u64) -> usize {
        plane.engine_mut().expire(now_secs)
    }

    #[test]
    fn v3_registration_and_forward_preserves_datagram_bytes() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        let first = feed(&mut plane, &io, A, &v3(1, 2, b"early"));
        assert_eq!(first.received, 1);
        assert_eq!(first.forwarded, 0);
        assert!(io.outbound().is_empty());
        assert_eq!(plane.engine().client_count(), 1);
        let second = feed(&mut plane, &io, B, &v3(2, 1, b"from-b"));
        assert_eq!(second.forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(A), v3(2, 1, b"from-b"))]);
        let third = feed(&mut plane, &io, A, &v3(1, 2, b"from-a"));
        assert_eq!(third.forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), v3(1, 2, b"from-a"))]);
        let empty = feed(&mut plane, &io, A, &v3(1, 2, b""));
        assert_eq!(empty.forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), v3(1, 2, b""))]);
        assert_eq!(plane.engine().client_count(), 2);
    }

    #[test]
    fn v3_spoofed_endpoint_and_self_send_are_dropped() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        feed(&mut plane, &io, A, &v3(1, 2, b"x"));
        feed(&mut plane, &io, B, &v3(2, 1, b"register"));
        io.take_outbound();
        let spoof = feed(&mut plane, &io, "198.51.100.30:40002", &v3(1, 2, b"spoof"));
        assert_eq!(spoof.forwarded, 0);
        let own = feed(&mut plane, &io, A, &v3(1, 1, b"self"));
        assert_eq!(own.forwarded, 0);
        let zero_sender = feed(&mut plane, &io, A, &v3(0, 2, b"zero"));
        assert_eq!(zero_sender.forwarded, 0);
        assert!(io.outbound().is_empty());
        let short = feed(&mut plane, &io, A, &[1, 2, 3]);
        assert_eq!(short.forwarded, 0);
    }

    #[test]
    fn v3_full_batch_queues_and_flushes_once() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        feed(&mut plane, &io, B, &v3(2, 1, b"register-b"));
        feed(&mut plane, &io, A, &v3(1, 2, b"register-a"));
        io.take_outbound();
        let calls_before = io.0.borrow().send_calls;
        for i in 0..crate::transport::BATCH_SIZE {
            io.push_in(A, &v3(1, 2, format!("p{i}").as_bytes()));
        }
        let stats = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(stats.received, crate::transport::BATCH_SIZE);
        assert_eq!(stats.forwarded, crate::transport::BATCH_SIZE);
        assert_eq!(stats.sent, crate::transport::BATCH_SIZE);
        assert_eq!(
            io.0.borrow().send_calls - calls_before,
            1,
            "one send batch per receive batch"
        );
        let sent = io.take_outbound();
        assert_eq!(sent.len(), crate::transport::BATCH_SIZE);
        for (i, (target, payload)) in sent.iter().enumerate() {
            assert_eq!(*target, mapped(B));
            assert_eq!(payload, &v3(1, 2, format!("p{i}").as_bytes()));
        }
    }

    #[test]
    fn step_processes_bounded_batches_per_call() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        let per_call = crate::server::MAX_RECV_BATCHES_PER_STEP * crate::transport::BATCH_SIZE;
        let packet = v3(0, 1, b"");
        for _ in 0..per_call * 2 {
            io.push_in(A, &packet);
        }

        let first = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(first.received, per_call);
        let second = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(second.received, per_call);
        let third = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(third.received, 0);
    }

    #[test]
    fn connection_reset_burst_is_bounded_per_step() {
        struct ResetIo {
            calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        }

        impl crate::transport::DatagramIo for ResetIo {
            fn poll(&mut self, _timeout: std::time::Duration) -> std::io::Result<()> {
                Ok(())
            }

            fn recv_batch(&mut self, _rx: &mut crate::transport::RecvBatch) -> std::io::Result<usize> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "injected reset",
                ))
            }

            fn send_batch(&mut self, _tx: &mut crate::transport::SendBatch) -> std::io::Result<usize> {
                Ok(0)
            }

            fn is_dual_stack(&self) -> bool {
                true
            }
        }

        let settings = super::in_memory_backend::v3_settings();
        let clock = crate::clock::Clock::new();
        let engine = crate::engine::v3::V3Engine::new(
            &settings,
            crate::engine::MaintenanceFlag::new(),
            clock.now_secs(),
            crate::local_ip::LocalIps::default(),
        );
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let io_calls = calls.clone();
        let mut plane = crate::server::DataPlaneLoop::new(engine, clock, 2048, move |_, _| {
            Ok(ResetIo { calls: io_calls })
        })
        .unwrap();
        let stats = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(stats.received, 0);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            crate::server::MAX_RECV_BATCHES_PER_STEP
        );
    }

    #[test]
    fn echo_reply_targets_sender_and_truncates_to_twelve_bytes() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        let ping: Vec<u8> = (0..50u8).collect();
        let stats = feed(&mut plane, &io, A, &ping);
        assert_eq!(
            stats.replied, 0,
            "non-zero first eight bytes are identifiers, not ping"
        );
        assert!(io.outbound().is_empty());
        let mut real = [0u8; 50];
        for (i, byte) in real.iter_mut().enumerate().skip(8) {
            *byte = (i as u8).wrapping_mul(7);
        }
        let stats = feed(&mut plane, &io, A, &real);
        assert_eq!(stats.replied, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(A), real[..12].to_vec())]);
        let short = feed(&mut plane, &io, A, &real[..49]);
        assert_eq!(short.replied, 0);
        let mut headers = real;
        headers[5] = 1;
        assert_eq!(feed(&mut plane, &io, A, &headers).replied, 0);
        assert!(io.outbound().is_empty());
    }

    #[test]
    fn partial_send_keeps_remaining_datagrams_for_later_flush() {
        let io = FakeIo::new();
        io.0.borrow_mut().send_limit = Some(3);
        let mut plane = v3_loop(io.clone());
        feed(&mut plane, &io, B, &v3(2, 1, b"b"));
        feed(&mut plane, &io, A, &v3(1, 2, b"a"));
        io.take_outbound();
        for i in 0..10u8 {
            io.push_in(A, &v3(1, 2, &[b'x', i]));
        }
        let stats = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(stats.forwarded, 10);
        assert_eq!(stats.sent, 10);
        let recorded = io.take_outbound();
        assert_eq!(recorded.len(), 10);
        assert!(recorded.iter().all(|(target, _)| *target == mapped(B)));
        for (i, (_, payload)) in recorded.iter().enumerate() {
            assert_eq!(payload, &v3(1, 2, &[b'x', i as u8]));
        }
        assert_eq!(plane.engine().client_count(), 2);
    }

    #[test]
    fn failed_send_is_counted_as_dropped_and_next_step_works() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        feed(&mut plane, &io, B, &v3(2, 1, b"b"));
        feed(&mut plane, &io, A, &v3(1, 2, b"a"));
        io.take_outbound();
        io.0.borrow_mut().fail_next_send = true;
        io.push_in(A, &v3(1, 2, b"lost-now"));
        let failed = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(failed.forwarded, 1);
        assert_eq!(failed.sent, 0);
        assert_eq!(failed.dropped_forward, 1);
        assert!(io.outbound().is_empty());
        let next = feed(&mut plane, &io, A, &v3(1, 2, b"after-failure"));
        assert_eq!(next.forwarded, 1);
        assert_eq!(next.sent, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), v3(1, 2, b"after-failure"))]);
    }

    #[test]
    fn capacity_denied_sender_is_dropped_and_not_remembered() {
        let io = FakeIo::new();
        let settings = crate::config::Settings {
            max_clients: 2,
            ..super::in_memory_backend::v3_settings()
        };
        let clock = crate::clock::Clock::new();
        let engine = crate::engine::v3::V3Engine::new(
            &settings,
            crate::engine::MaintenanceFlag::new(),
            clock.now_secs(),
            crate::local_ip::LocalIps::default(),
        );
        let io2 = io.clone();
        let mut plane = crate::server::DataPlaneLoop::new(engine, clock, 2048, move |_, _| Ok(io2)).unwrap();
        feed(&mut plane, &io, A, &v3(1, 2, b"reg-a"));
        feed(&mut plane, &io, B, &v3(2, 1, b"reg-b"));
        io.take_outbound();
        assert_eq!(plane.engine().client_count(), 2);
        let c = "192.0.2.44:50000";
        let denied = feed(&mut plane, &io, c, &v3(3, 2, b"from-c"));
        assert_eq!(denied.forwarded, 0);
        assert!(io.outbound().is_empty());
        assert_eq!(plane.engine().client_count(), 2);
        let to_c = feed(&mut plane, &io, A, &v3(1, 3, b"to-c"));
        assert_eq!(to_c.forwarded, 0);
        assert!(io.outbound().is_empty());
        let existing = feed(&mut plane, &io, A, &v3(1, 2, b"still-works"));
        assert_eq!(existing.forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), v3(1, 2, b"still-works"))]);
    }

    #[test]
    fn v3_quota_counts_sessions_per_ip_across_ports() {
        use crate::engine::{Action, Engine, MaintenanceFlag};
        use crate::protocol::Endpoint;

        let settings = Settings {
            max_clients: 10,
            ip_limit: 1,
            client_timeout: 60,
            ..super::in_memory_backend::v3_settings()
        };
        let mut engine = crate::engine::v3::V3Engine::new(
            &settings,
            MaintenanceFlag::new(),
            1_000,
            crate::local_ip::LocalIps::default(),
        );
        let a1 = Endpoint::new("198.51.100.10".parse().unwrap(), 40000);
        let a2 = Endpoint::new("198.51.100.10".parse().unwrap(), 40001);
        let a3 = Endpoint::new("198.51.100.10".parse().unwrap(), 40002);
        let b = Endpoint::new("203.0.113.20".parse().unwrap(), 41000);

        assert!(matches!(
            engine.handle(&v3(1, 2, b"a-one"), a1, 1_000),
            Action::None
        ));
        assert!(matches!(
            engine.handle(&v3(2, 1, b"b-one"), b, 1_000),
            Action::Forward(_)
        ));
        assert_eq!(engine.client_count(), 2);

        // Same IP, new source port and new ID is still over ip_limit=1 from that IP.
        assert!(matches!(
            engine.handle(&v3(3, 2, b"a-two"), a2, 1_000),
            Action::None
        ));
        assert_eq!(engine.client_count(), 2);

        // Same IP, new source port for an active ID is not a rebind either.
        assert!(matches!(
            engine.handle(&v3(1, 2, b"a-rebind-active"), a2, 1_000),
            Action::None
        ));
        assert_eq!(engine.client_count(), 2);

        // After timeout, port-only rebind is admitted and does not consume another IP slot.
        assert!(matches!(
            engine.handle(&v3(1, 2, b"a-rebind-after-timeout"), a2, 1_060),
            Action::Forward(_)
        ));
        assert!(matches!(
            engine.handle(&v3(3, 2, b"a-after-timeout"), a3, 1_060),
            Action::None
        ));
        assert_eq!(engine.client_count(), 2);

        // After timeout, a fresh ID from the already-capped IP still cannot register.
        assert!(matches!(
            engine.handle(&v3(4, 2, b"a-fresh-after-timeout"), a3, 1_060),
            Action::None
        ));
        assert_eq!(engine.client_count(), 2);

        // A different IP is unaffected by the capped IP and can register.
        assert!(matches!(
            engine.handle(
                &v3(4, 2, b"c-fresh"),
                Endpoint::new("192.0.2.30".parse().unwrap(), 42000),
                1_060
            ),
            Action::Forward(_)
        ));
        assert_eq!(engine.client_count(), 3);
    }

    #[test]
    fn v3_expiry_releases_per_ip_quota() {
        use crate::engine::{Action, Engine, MaintenanceFlag};
        use crate::protocol::Endpoint;

        let settings = Settings {
            max_clients: 10,
            ip_limit: 1,
            client_timeout: 30,
            ..super::in_memory_backend::v3_settings()
        };
        let mut engine = crate::engine::v3::V3Engine::new(
            &settings,
            MaintenanceFlag::new(),
            0,
            crate::local_ip::LocalIps::default(),
        );
        let a1 = Endpoint::new("198.51.100.10".parse().unwrap(), 40000);
        let a2 = Endpoint::new("198.51.100.10".parse().unwrap(), 40001);
        assert!(matches!(engine.handle(&v3(1, 2, b"a"), a1, 0), Action::None));
        assert_eq!(engine.client_count(), 1);
        // Another source port from the same IP is denied until the first session expires.
        assert!(matches!(engine.handle(&v3(2, 1, b"b"), a2, 10), Action::None));
        assert_eq!(engine.client_count(), 1);
        assert_eq!(engine.expire(30), 0);
        // After expiry, a fresh ID from the same IP on a new port fits the freed quota.
        assert!(matches!(engine.handle(&v3(2, 0, b"b"), a2, 30), Action::None));
        assert_eq!(engine.client_count(), 1);
    }

    #[test]
    fn v3_and_v4_quotas_are_shared_across_ipv6_64_prefix() {
        use crate::engine::{Action, Engine, MaintenanceFlag};
        use crate::protocol::Endpoint;

        let relay_settings = Settings {
            max_clients: 10,
            ip_limit: 1,
            client_timeout: 60,
            ..super::in_memory_backend::v3_settings()
        };
        let mut relay = crate::engine::v3::V3Engine::new(
            &relay_settings,
            MaintenanceFlag::new(),
            0,
            crate::local_ip::LocalIps::default(),
        );
        let matchmaking_settings = Settings {
            matchmaking_max_clients: 10,
            matchmaking_ip_limit: 1,
            matchmaking_client_timeout: 25,
            ..super::in_memory_backend::v3_settings()
        };
        let mut matchmaking = crate::engine::v3::V3Engine::new_matchmaking(
            &matchmaking_settings,
            MaintenanceFlag::new(),
            0,
            crate::local_ip::LocalIps::default(),
        );
        let first = Endpoint::new("2001:db8:1:2::1".parse().unwrap(), 40000);
        let second = Endpoint::new("2001:db8:1:2::2".parse().unwrap(), 40001);
        let other_prefix = Endpoint::new("2001:db8:1:3::1".parse().unwrap(), 40002);

        for engine in [&mut relay, &mut matchmaking] {
            assert_eq!(engine.handle(&v3(1, 0, b""), first, 0), Action::None);
            assert_eq!(engine.client_count(), 1);
            assert_eq!(engine.handle(&v3(2, 0, b""), second, 0), Action::None);
            assert_eq!(engine.client_count(), 1);
            assert_eq!(engine.handle(&v3(3, 0, b""), other_prefix, 0), Action::None);
            assert_eq!(engine.client_count(), 2);
        }
    }

    #[test]
    fn v2_lobby_reservation_and_relay_end_to_end() {
        let io = FakeIo::new();
        let mut plane = v2_loop(io.clone());
        assert!(matches!(
            plane.engine_mut().reserve(1, "127.0.0.1".parse().unwrap()),
            Reservation::InvalidCount
        ));
        assert!(matches!(
            plane.engine_mut().reserve(9, "127.0.0.1".parse().unwrap()),
            Reservation::InvalidCount
        ));
        assert_eq!(plane.engine().occupied(), 0);
        let Reservation::Granted(ids) = plane.engine_mut().reserve(2, "127.0.0.1".parse().unwrap()) else {
            panic!("expected two ids");
        };
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().all(|&id| id > 0 && id < 32767));
        assert_ne!(ids[0], ids[1]);
        let (first, second) = (ids[0] as u16, ids[1] as u16);
        feed(&mut plane, &io, A, &v2(first, second, b"a-hello"));
        assert!(io.outbound().is_empty(), "receiver not yet bound");
        feed(&mut plane, &io, B, &v2(second, first, b"b-hello"));
        assert_eq!(
            io.take_outbound(),
            vec![(mapped(A), v2(second, first, b"b-hello"))]
        );
        feed(&mut plane, &io, A, &v2(first, second, b"a-again"));
        assert_eq!(
            io.take_outbound(),
            vec![(mapped(B), v2(first, second, b"a-again"))]
        );
        assert_eq!(plane.engine().claimed_count(), 2);
        let bad = feed(&mut plane, &io, A, &v2(3, second, b"bad"));
        assert_eq!(bad.forwarded, 0);
        let hijacked = feed(&mut plane, &io, "198.51.100.99:1", &v2(first, second, b"hijack"));
        assert_eq!(hijacked.forwarded, 0);
        let own = feed(&mut plane, &io, A, &v2(first, first, b"self"));
        assert_eq!(own.forwarded, 0);
        let Reservation::Granted(ids) = plane.engine_mut().reserve(3, "127.0.0.1".parse().unwrap()) else {
            panic!()
        };
        let unclaimed = ids[2] as u16;
        assert_eq!(plane.engine().occupied(), 5);
        let c = "203.0.113.77:5000";
        feed(&mut plane, &io, c, &v2(unclaimed, first, b"from-unclaimed"));
        assert_eq!(
            io.take_outbound(),
            vec![(mapped(A), v2(unclaimed, first, b"from-unclaimed"))]
        );
    }

    #[test]
    fn v2_capacity_rejects_without_partial_allocation() {
        let io = FakeIo::new();
        let settings = crate::config::Settings {
            max_clients: 9,
            ..crate::config::Settings::default()
        };
        let clock = crate::clock::Clock::new();
        let engine = crate::engine::v2::V2Engine::new_isolated(
            &settings,
            crate::engine::MaintenanceFlag::new(),
            clock,
        );
        let mut plane =
            crate::server::DataPlaneLoop::new(engine, clock, settings.max_packet_size, move |_, _| {
                Ok(io.clone())
            })
            .unwrap();
        assert!(
            matches!(plane.engine_mut().reserve(7, "127.0.0.1".parse().unwrap()), Reservation::Granted(ref ids) if ids.len() == 7)
        );
        assert_eq!(plane.engine().occupied(), 7);
        assert!(matches!(
            plane.engine_mut().reserve(3, "127.0.0.2".parse().unwrap()),
            Reservation::InsufficientCapacity
        ));
        assert_eq!(plane.engine().occupied(), 7);
        assert!(
            matches!(plane.engine_mut().reserve(2, "127.0.0.2".parse().unwrap()), Reservation::Granted(ref ids) if ids.len() == 2)
        );
        assert_eq!(plane.engine().occupied(), 9);
        assert!(matches!(
            plane.engine_mut().reserve(2, "127.0.0.3".parse().unwrap()),
            Reservation::InsufficientCapacity
        ));
        assert_eq!(plane.engine().occupied(), 9);
    }

    #[test]
    fn v2_ping_and_endpoint_limit() {
        let io = FakeIo::new();
        let mut plane = v2_loop(io.clone());
        let ping = [0u8; 50];
        assert_eq!(feed(&mut plane, &io, A, &ping).replied, 1);
        assert_eq!(feed(&mut plane, &io, A, &ping[..49]).replied, 0);
        for _ in 2..=20 {
            assert_eq!(feed(&mut plane, &io, A, &ping).replied, 1);
        }
        assert_eq!(feed(&mut plane, &io, A, &ping).replied, 0);
        assert_eq!(feed(&mut plane, &io, "198.51.100.10:40001", &ping).replied, 0);
        assert_eq!(feed(&mut plane, &io, "203.0.113.20:40001", &ping).replied, 1);
    }

    #[test]
    fn v3_ping_quota_is_shared_by_source_port() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        let ping = [0u8; 50];
        for i in 0..20 {
            let source = format!("198.51.100.10:{}", 41000 + i);
            assert_eq!(feed(&mut plane, &io, &source, &ping).replied, 1);
        }
        assert_eq!(feed(&mut plane, &io, "198.51.100.10:42000", &ping).replied, 0);
        assert_eq!(feed(&mut plane, &io, "203.0.113.20:42000", &ping).replied, 1);
    }

    #[test]
    fn expiry_keeps_fresh_sessions() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        feed(&mut plane, &io, A, &v3(1, 25, b"register-1"));
        feed(&mut plane, &io, B, &v3(2, 26, b"register-2"));
        assert_eq!(plane.engine().client_count(), 2);
        assert_eq!(plane.expire(), 2);
        assert!(io.outbound().is_empty());
    }

    #[test]
    fn v2_reserved_slot_survives_until_timeout_then_removed() {
        let io = FakeIo::new();
        let mut plane = v2_loop(io.clone());
        assert!(matches!(
            plane.engine_mut().reserve(2, "127.0.0.1".parse().unwrap()),
            Reservation::Granted(_)
        ));
        assert_eq!(plane.engine().occupied(), 2);
        assert_eq!(engine_expire(&mut plane, 0), 2);
        assert_eq!(engine_expire(&mut plane, 30), 2);
        assert_eq!(engine_expire(&mut plane, 60), 0);
        assert_eq!(plane.engine().occupied(), 0);
    }

    #[test]
    fn claimed_v2_slot_expires_relative_to_last_seen() {
        let io = FakeIo::new();
        let mut plane = v2_loop(io.clone());
        let Reservation::Granted(ids) = plane.engine_mut().reserve(2, "127.0.0.1".parse().unwrap()) else {
            panic!()
        };
        let (first, second) = (ids[0] as u16, ids[1] as u16);
        let a = crate::protocol::Endpoint::new("198.51.100.10".parse().unwrap(), 40000);
        let b = crate::protocol::Endpoint::new("203.0.113.20".parse().unwrap(), 40001);
        plane.engine_mut().handle(&v2(first, second, b"register"), a, 0);
        plane.engine_mut().handle(&v2(second, first, b"register"), b, 0);
        assert_eq!(engine_expire(&mut plane, 59), 2);
        assert_eq!(engine_expire(&mut plane, 60), 0);
        assert_eq!(engine_expire(&mut plane, 120), 0);
    }

    #[test]
    fn maintenance_blocks_new_v2_reservations() {
        let io = FakeIo::new();
        let mut plane = v2_loop(io.clone());
        let maintenance = plane.engine_mut().maintenance_flag();
        maintenance.store(true);
        assert!(matches!(
            plane.engine_mut().reserve(2, "127.0.0.1".parse().unwrap()),
            Reservation::Maintenance
        ));
        assert_eq!(plane.engine().occupied(), 0);
        maintenance.store(false);
        assert!(matches!(
            plane.engine_mut().reserve(2, "127.0.0.1".parse().unwrap()),
            Reservation::Granted(_)
        ));
    }

    #[test]
    fn v3_maintenance_command_toggles_and_respects_cooldown() {
        use sha1::{Digest, Sha1};
        let io = FakeIo::new();
        let settings = Settings {
            maintenance_password: "secretpw".to_string(),
            ..v3_settings()
        };
        let clock = crate::clock::Clock::new();
        let maintenance = crate::engine::MaintenanceFlag::new();
        let engine = crate::engine::v3::V3Engine::new(
            &settings,
            maintenance.clone(),
            clock.now_secs(),
            crate::local_ip::LocalIps::default(),
        );
        let mut plane =
            crate::server::DataPlaneLoop::new(engine, clock, settings.max_packet_size, move |_, _| {
                Ok(io.clone())
            })
            .unwrap();
        let digest: [u8; 20] = Sha1::digest(b"secretpw").into();
        let a = crate::protocol::Endpoint::new("198.51.100.10".parse().unwrap(), 40000);

        plane.engine_mut().handle(&maintenance_command(&digest), a, 59);
        assert!(!maintenance.load());
        plane.engine_mut().handle(&maintenance_command(&digest), a, 100);
        assert!(maintenance.load());
        plane.engine_mut().handle(&maintenance_command(&digest), a, 159);
        assert!(maintenance.load());

        plane.engine_mut().handle(&maintenance_command(&digest), a, 160);
        assert!(!maintenance.load());
    }

    #[test]
    fn v3_maintenance_command_rejects_wrong_digest() {
        let io = FakeIo::new();
        let settings = Settings {
            maintenance_password: "secretpw".to_string(),
            ..v3_settings()
        };
        let (mut plane, maintenance) = v3_loop_with_settings(io.clone(), settings);
        feed(&mut plane, &io, A, &maintenance_command(&[0u8; 20]));
        assert!(!maintenance.load());
    }

    #[test]
    fn unsent_replies_are_classified_as_dropped_reply() {
        let io = FakeIo::new();
        let mut plane = v3_loop(io.clone());
        feed(&mut plane, &io, A, &v3(1, 0xffff_fffe, b"a"));
        feed(&mut plane, &io, B, &v3(2, 0xffff_fffe, b"b"));
        assert!(io.take_outbound().is_empty());
        io.0.borrow_mut().fail_sends_after_bytes = Some(40);
        io.push_in(A, &v3(1, 2, &[b'x'; 30]));
        io.push_in(A, &[0u8; 50]);
        let stats = plane.step(std::time::Duration::from_millis(0)).unwrap();
        assert_eq!(stats.forwarded, 1);
        assert_eq!(stats.replied, 1);
        assert_eq!(stats.sent, 0);
        assert_eq!(stats.dropped_forward, 1);
        assert_eq!(stats.dropped_reply, 1);
    }

    #[test]
    fn ipv4_only_loop_targets_plain_ipv4_and_keeps_relay_working() {
        let io = FakeIo::ipv4_only();
        let mut plane = v3_loop(io.clone());
        feed(&mut plane, &io, A, &v3(1, 2, b"early"));
        feed(&mut plane, &io, B, &v3(2, 1, b"from-b"));
        assert_eq!(
            io.take_outbound(),
            vec![(plain(A), v3(2, 1, b"from-b"))],
            "plain v4 target"
        );
        feed(&mut plane, &io, A, &v3(1, 2, b"from-a"));
        assert_eq!(io.take_outbound(), vec![(plain(B), v3(1, 2, b"from-a"))]);
        // Ping replies also use the plain IPv4 target on an IPv4-only socket.
        let mut ping = [0u8; 50];
        for (i, byte) in ping.iter_mut().enumerate().skip(8) {
            *byte = i as u8;
        }
        let stats = feed(&mut plane, &io, A, &ping);
        assert_eq!(stats.replied, 1);
        assert_eq!(io.take_outbound(), vec![(plain(A), ping[..12].to_vec())]);
    }

    #[test]
    fn ipv4_only_v2_loop_uses_plain_ipv4_targets() {
        let io = FakeIo::ipv4_only();
        let mut plane = v2_loop(io.clone());
        let Reservation::Granted(ids) = plane.engine_mut().reserve(2, "127.0.0.1".parse().unwrap()) else {
            panic!("expected two ids");
        };
        let (first, second) = (ids[0] as u16, ids[1] as u16);
        feed(&mut plane, &io, A, &v2(first, second, b"a-hello"));
        feed(&mut plane, &io, B, &v2(second, first, b"b-hello"));
        assert_eq!(
            io.take_outbound(),
            vec![(plain(A), v2(second, first, b"b-hello"))]
        );
        feed(&mut plane, &io, A, &v2(first, second, b"a-again"));
        assert_eq!(
            io.take_outbound(),
            vec![(plain(B), v2(first, second, b"a-again"))]
        );
        assert!(plain(A).is_ipv4());
    }

    #[test]
    fn send_batch_tracks_reply_classification_and_consumes_in_order() {
        let a: SocketAddr = mapped(A);
        let target: SocketAddr = mapped(B);
        let mut tx = crate::transport::SendBatch::new(2048, 2);
        assert!(tx.push(b"forward", a));
        assert!(tx.push_reply(b"ping-reply", target));
        assert_eq!(tx.reply_count(), 1);
        tx.consume(1);
        assert_eq!(tx.reply_count(), 1);
        tx.consume(1);
        assert_eq!(tx.reply_count(), 0);
        assert!(tx.is_empty());
    }

    #[test]
    fn v4_matchmaking_relays_negotiation_and_registration_only() {
        let io = FakeIo::new();
        let mut plane = v4_loop(io.clone());
        let reg_a = v3(1, 0, &[]);
        let reg_b = v3(2, 0, &[]);
        assert_eq!(feed(&mut plane, &io, A, &reg_a).forwarded, 0);
        assert_eq!(feed(&mut plane, &io, B, &reg_b).forwarded, 0);
        assert_eq!(plane.engine().client_count(), 2);

        let list = negotiation(1, 2, 0x0f, b"table-payload");
        let set = negotiation(2, 1, 0x10, b"ranked");
        assert_eq!(feed(&mut plane, &io, A, &list).forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), list)]);
        assert_eq!(feed(&mut plane, &io, B, &set).forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(A), set)]);
        // The minimum valid negotiation packet is header + magic + one type byte.
        let minimum = negotiation(1, 2, 0x0f, b"");
        assert_eq!(minimum.len(), 15);
        assert_eq!(feed(&mut plane, &io, A, &minimum).forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), minimum)]);
    }

    #[test]
    fn v4_matchmaking_drops_game_data_and_unnegotiated_packets() {
        let io = FakeIo::new();
        let mut plane = v4_loop(io.clone());
        feed(&mut plane, &io, A, &v3(1, 0, &[]));
        feed(&mut plane, &io, B, &v3(2, 0, &[]));
        for packet in [
            v3(1, 2, b"raw-game-data"),
            v3(1, 2, b""),
            v3(1, 2, b"CNCNET"),
            v3(1, 2, b"XCNCNET\x0fpayload"),
            v3(1, 2, b"CNCNet\x0fpayload"),
            v3(1, 2, b" CNCNET\x0fpayload"),
        ] {
            assert_eq!(feed(&mut plane, &io, A, &packet).forwarded, 0);
        }
        let to_command = negotiation(1, u32::MAX, 0x0f, b"payload");
        assert_eq!(feed(&mut plane, &io, A, &to_command).forwarded, 0);
        let unknown_to_command = negotiation(99, u32::MAX, 0x0f, b"payload");
        assert_eq!(
            feed(&mut plane, &io, "192.0.2.99:50000", &unknown_to_command).forwarded,
            0
        );
        assert_eq!(plane.engine().client_count(), 2);
        assert!(io.outbound().is_empty());
        let oversized = negotiation(1, 2, 0x0f, &vec![0x55; 1201]);
        assert_eq!(feed(&mut plane, &io, A, &oversized).forwarded, 0);
        assert!(io.outbound().is_empty());
        let exact = negotiation(1, 2, 0x10, &vec![0x55; 1200 - 15]);
        assert_eq!(feed(&mut plane, &io, A, &exact).forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), exact)]);
    }

    #[test]
    fn v4_matchmaking_drops_commands_and_oversized_registrations() {
        let io = FakeIo::new();
        let mut plane = v4_loop(io.clone());
        let mut short_registration = v3(1, 0, &[]);
        short_registration.pop();
        assert_eq!(feed(&mut plane, &io, A, &short_registration).received, 1);
        assert_eq!(plane.engine().client_count(), 0);
        let oversized_registration = v3(1, 0, &[0u8; 1]);
        assert_eq!(feed(&mut plane, &io, A, &oversized_registration).forwarded, 0);
        assert_eq!(plane.engine().client_count(), 0);
        let command = maintenance_command(&[0u8; 20]);
        assert_eq!(feed(&mut plane, &io, A, &command).forwarded, 0);
        assert!(io.outbound().is_empty());
    }

    #[test]
    fn v4_matchmaking_ping_works_and_stray_negotiation_registers_sender() {
        let io = FakeIo::new();
        let mut plane = v4_loop(io.clone());
        let ping = [0u8; 50];
        let stats = feed(&mut plane, &io, A, &ping);
        assert_eq!(stats.replied, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(A), ping[..12].to_vec())]);
        feed(&mut plane, &io, B, &v3(2, 0, &[]));
        let stray = negotiation(1, 2, 0x0f, b"stray");
        let stats = feed(&mut plane, &io, "198.51.100.99:50000", &stray);
        assert_eq!(stats.forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), stray)]);
    }

    #[test]
    fn v4_matchmaking_uses_matchmaking_limits() {
        let settings = Settings {
            max_clients: 1,
            ip_limit: 1,
            client_timeout: 60,
            matchmaking_max_clients: 10,
            matchmaking_ip_limit: 1,
            matchmaking_client_timeout: 25,
            ..super::in_memory_backend::v3_settings()
        };
        let io = FakeIo::new();
        let mut plane = v4_loop_with_settings(io.clone(), settings);
        feed(&mut plane, &io, A, &v3(1, 0, &[]));
        feed(&mut plane, &io, B, &v3(2, 0, &[]));
        assert_eq!(plane.engine().client_count(), 2);
        // The relay limit of 1 does not cap matchmaking; its own per-IP limit of 1 does.
        // Different ports from the same IP still share the matchmaking IP quota.
        let other_port = "198.51.100.10:40001";
        feed(&mut plane, &io, other_port, &v3(4, 0, &[]));
        assert_eq!(plane.engine().client_count(), 2);
        // Matchmaking timeout is 25s, not the relay timeout of 60s.
        assert_eq!(plane.engine_mut().expire(24), 2);
        assert_eq!(plane.engine_mut().expire(25), 0);
        // Expiry released the per-IP slot for a fresh ID from the same address.
        feed(&mut plane, &io, other_port, &v3(4, 0, &[]));
        assert_eq!(plane.engine().client_count(), 1);
    }

    #[test]
    fn v4_matchmaking_enforces_its_own_capacity_and_custom_relay_limit() {
        let settings = Settings {
            max_clients: 10,
            ip_limit: 10,
            client_timeout: 60,
            matchmaking_max_clients: 3,
            matchmaking_ip_limit: 10,
            matchmaking_client_timeout: 25,
            matchmaking_max_relay_bytes: 256,
            ..super::in_memory_backend::v3_settings()
        };
        let io = FakeIo::new();
        let mut plane = v4_loop_with_settings(io.clone(), settings);
        feed(&mut plane, &io, A, &v3(1, 0, &[]));
        feed(&mut plane, &io, B, &v3(2, 0, &[]));
        feed(&mut plane, &io, "192.0.2.30:50002", &v3(3, 0, &[]));
        assert_eq!(plane.engine().client_count(), 3);
        // Matchmaking capacity is 3, not the relay limit of 10.
        feed(&mut plane, &io, "192.0.2.4:50003", &v3(4, 0, &[]));
        assert_eq!(plane.engine().client_count(), 3);
        let oversized = negotiation(1, 2, 0x0f, &vec![0x55; 256 - 14]);
        assert_eq!(oversized.len(), 257);
        assert_eq!(feed(&mut plane, &io, A, &oversized).forwarded, 0);
        assert!(io.outbound().is_empty());
        let exact = negotiation(1, 2, 0x0f, &vec![0x55; 256 - 15]);
        assert_eq!(exact.len(), 256);
        assert_eq!(feed(&mut plane, &io, A, &exact).forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), exact)]);
        assert_eq!(plane.engine_mut().expire(24), 3);
        assert_eq!(plane.engine_mut().expire(25), 0);
    }

    #[test]
    fn v4_matchmaking_ping_is_rate_limited_per_ip() {
        let settings = Settings {
            max_pings_per_ip: 2,
            max_pings_global: 4,
            ..super::in_memory_backend::v3_settings()
        };
        let io = FakeIo::new();
        let mut plane = v4_loop_with_settings(io.clone(), settings);
        let ping = [0u8; 50];
        assert_eq!(feed(&mut plane, &io, "198.51.100.10:41000", &ping).replied, 1);
        assert_eq!(feed(&mut plane, &io, "198.51.100.10:41001", &ping).replied, 1);
        assert_eq!(feed(&mut plane, &io, "198.51.100.10:41002", &ping).replied, 0);
        assert_eq!(feed(&mut plane, &io, "203.0.113.20:41000", &ping).replied, 1);
        assert_eq!(plane.engine().client_count(), 0);
    }

    #[test]
    fn v4_never_executes_maintenance_commands() {
        use crate::engine::Action;
        use crate::protocol::Endpoint;
        use sha1::{Digest, Sha1};
        let settings = Settings {
            maintenance_password: "secretpw".to_string(),
            ..super::in_memory_backend::v3_settings()
        };
        let maintenance = crate::engine::MaintenanceFlag::new();
        let mut engine = crate::engine::v3::V3Engine::new_matchmaking(
            &settings,
            maintenance.clone(),
            0,
            crate::local_ip::LocalIps::default(),
        );
        let digest: [u8; 20] = Sha1::digest(b"secretpw").into();
        let a = Endpoint::new("198.51.100.10".parse().unwrap(), 40000);
        assert!(matches!(
            engine.handle(&maintenance_command(&digest), a, 60),
            Action::None
        ));
        assert!(!maintenance.load());
        assert_eq!(engine.client_count(), 0);
    }

    #[test]
    fn oversized_received_packets_do_not_reach_matchmaking_engine() {
        // Even if validation is bypassed, the data plane rejects packets over
        // its receive limit before they reach any engine.
        let settings = Settings {
            max_packet_size: 512,
            matchmaking_max_relay_bytes: 700,
            ..super::in_memory_backend::v3_settings()
        };
        let io = FakeIo::new();
        let mut plane = v4_loop_with_settings(io.clone(), settings);
        feed(&mut plane, &io, A, &v3(1, 0, &[]));
        feed(&mut plane, &io, B, &v3(2, 0, &[]));
        let oversized = negotiation(1, 2, 0x0f, &vec![0x55; 600 - 15]);
        assert_eq!(oversized.len(), 600);
        let stats = feed(&mut plane, &io, A, &oversized);
        assert_eq!(stats.received, 1);
        assert_eq!(stats.forwarded, 0);
        assert!(io.outbound().is_empty());
        let exact = negotiation(1, 2, 0x0f, &vec![0x55; 512 - 15]);
        assert_eq!(feed(&mut plane, &io, A, &exact).forwarded, 1);
        assert_eq!(io.take_outbound(), vec![(mapped(B), exact)]);
    }
}
