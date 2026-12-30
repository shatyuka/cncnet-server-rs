//! Peer-to-peer NAT traversal responder.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::clock::Clock;
use crate::engine::ping::{PING_WINDOW_SECS, ReplyBudget};
use crate::local_ip::LocalIps;
use crate::protocol::Endpoint;
use crate::protocol::stun;
use crate::transport::{Backend, DatagramIo, DatagramSocket, RecvBatch, SendBatch, StopFlag};

pub const COUNTER_RESET_SECS: u64 = PING_WINDOW_SECS;
/// STUN replies allowed per source prefix (IPv4 address or IPv6 /64) per window.
pub const MAX_REQUESTS_PER_SOURCE: u32 = 20;
/// Backwards-compatible alias for [`MAX_REQUESTS_PER_SOURCE`].
pub const MAX_REQUESTS_PER_IP: u32 = MAX_REQUESTS_PER_SOURCE;
/// STUN replies allowed across all sources per 60-second window, refilled continuously.
pub const MAX_REPLIES_GLOBAL: u64 = 5000;
/// Previous name kept for source compatibility; the value is now a reply budget.
#[deprecated(note = "use MAX_REPLIES_GLOBAL; this value now counts replies per 60-second window")]
pub const MAX_ADDRESSES_GLOBAL: usize = MAX_REPLIES_GLOBAL as usize;
pub const BATCH: usize = 32;
pub const MAX_DATAGRAM_SIZE: usize = 128;
// Bound one receive turn so the outer loop can observe the stop flag.
pub(crate) const MAX_STUN_BATCHES_PER_STEP: usize = 8;

pub struct StunResponder {
    clock: Clock,
    budget: ReplyBudget,
}

impl StunResponder {
    pub fn new(clock: Clock, local_ips: LocalIps) -> Self {
        Self {
            clock,
            budget: ReplyBudget::new(MAX_REQUESTS_PER_SOURCE, MAX_REPLIES_GLOBAL, local_ips),
        }
    }

    #[inline]
    pub fn accept(&mut self, ip: IpAddr, now_secs: u64) -> bool {
        self.budget.try_acquire(ip, now_secs)
    }

    #[cfg(test)]
    pub fn per_ip(&self, ip: IpAddr) -> u32 {
        self.budget.count_for(ip)
    }
}

/// Builds a reply for `from` if `buf` is a valid request, filling padding with
/// `random`. `from` must be the normalized remote endpoint.
#[inline]
pub fn reply_for(
    buf: &[u8],
    from: Endpoint,
    random: impl FnOnce(&mut [u8]),
) -> Option<[u8; stun::REPLY_LEN]> {
    if !stun::is_request(buf) || !from.is_usable() {
        return None;
    }
    let mut out = [0u8; stun::REPLY_LEN];
    stun::build_reply(
        crate::protocol::normalize_ip(from.ip),
        from.port,
        &mut out,
        random,
    );
    Some(out)
}

#[derive(Default)]
pub struct StunStats {
    pub requests: std::sync::atomic::AtomicU64,
    pub replies: std::sync::atomic::AtomicU64,
}

struct StunLoop<IO: DatagramIo> {
    io: IO,
    rx: RecvBatch,
    tx: SendBatch,
    responder: StunResponder,
    stats: Arc<StunStats>,
    dual_stack: bool,
}

impl<IO: DatagramIo> StunLoop<IO> {
    fn step(&mut self) -> io::Result<()> {
        self.io.poll(Duration::from_millis(20))?;
        for _ in 0..MAX_STUN_BATCHES_PER_STEP {
            let count = match self.io.recv_batch(&mut self.rx) {
                Ok(n) => n.min(self.rx.capacity()),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(err) => return Err(err),
            };
            if count == 0 {
                break;
            }
            let now = self.responder.clock.now_secs();
            let mut replies = 0usize;
            for index in 0..count {
                let len = self.rx.slot_len(index);
                if len > MAX_DATAGRAM_SIZE {
                    continue;
                }
                let addr = self.rx.address(index);
                let slot = &self.rx.slot(index)[..len];
                if !stun::is_request(slot) {
                    continue;
                }
                let from = Endpoint::from_socket_addr(addr);
                if !from.is_usable() || !self.responder.accept(from.ip, now) {
                    continue;
                }
                self.stats
                    .requests
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(bytes) = reply_for(slot, from, fill_random) {
                    let target = if self.dual_stack {
                        SocketAddr::new(addr.ip(), addr.port())
                    } else {
                        SocketAddr::new(crate::protocol::normalize_ip(addr.ip()), addr.port())
                    };
                    if self.tx.push(&bytes, target) {
                        replies += 1;
                    }
                }
            }
            if replies > 0 {
                if let Ok(sent) = self.io.send_batch(&mut self.tx) {
                    self.stats
                        .replies
                        .fetch_add(sent as u64, std::sync::atomic::Ordering::Relaxed);
                }
                self.tx.clear();
            }
            if count < self.rx.capacity() {
                break;
            }
        }
        Ok(())
    }
}

fn fill_random(dst: &mut [u8]) {
    if getrandom::fill(dst).is_err() {
        for (i, b) in dst.iter_mut().enumerate() {
            *b = (std::process::id() as u8).wrapping_add(i as u8);
        }
    }
}

pub struct StunServer {
    pub port: u16,
    pub stop: StopFlag,
    pub stats: Arc<StunStats>,
    pub dual_stack: bool,
    thread: JoinHandle<()>,
}

impl StunServer {
    pub fn stop_and_join(self) {
        self.stop.stop();
        let _ = self.thread.join();
    }

    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }
}

pub fn start(port: u16, clock: Clock, local_ips: LocalIps) -> io::Result<StunServer> {
    let socket = DatagramSocket::bind(port, Some(512 << 10), None)?;
    let dual_stack = socket.is_dual_stack();
    let bound = socket.local_addr()?;
    let stats = Arc::new(StunStats::default());
    let stop = StopFlag::new();
    let thread_stop = stop.clone();
    let thread_stats = stats.clone();
    let socket_dual_stack = dual_stack;
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    let thread = std::thread::Builder::new()
        .name(format!("cncnet-stun-{port}"))
        .spawn(move || {
            let mut rx = RecvBatch::new(MAX_DATAGRAM_SIZE, BATCH);
            let tx = SendBatch::new(MAX_DATAGRAM_SIZE, BATCH);
            let io = match Backend::new(socket, &mut rx, &tx) {
                Ok(io) => {
                    let _ = ready_tx.send(Ok(()));
                    io
                }
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            let mut stun_loop = StunLoop {
                io,
                rx,
                tx,
                responder: StunResponder::new(clock, local_ips),
                stats: thread_stats,
                dual_stack: socket_dual_stack,
            };
            while !thread_stop.is_stopped() {
                if let Err(err) = stun_loop.step() {
                    tracing::warn!(target: "cncnet_server::runtime", error = %err, "STUN loop I/O error");
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        })?;
    match ready_rx.recv() {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let _ = thread.join();
            return Err(err);
        }
        Err(_) => {
            return Err(io::Error::other("STUN thread failed to start"));
        }
    }
    tracing::info!(
        target: "cncnet_server::server",
        "PeerToPeer UDP server started on port {bound} ({}).",
        if dual_stack { "dual-stack" } else { "IPv4-only" }
    );
    Ok(StunServer {
        port: bound.port(),
        stop,
        stats,
        dual_stack,
        thread,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    struct FullIo {
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl crate::transport::DatagramIo for FullIo {
        fn poll(&mut self, _timeout: Duration) -> io::Result<()> {
            Ok(())
        }

        fn recv_batch(&mut self, rx: &mut crate::transport::RecvBatch) -> io::Result<usize> {
            let capacity = rx.capacity();
            for index in 0..capacity {
                rx.slot_mut(index)[0] = 0;
                rx.set_len(index, 1);
                rx.set_address(index, "203.0.113.1:1234".parse().unwrap());
            }
            self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(capacity)
        }

        fn send_batch(&mut self, _tx: &mut crate::transport::SendBatch) -> io::Result<usize> {
            Ok(0)
        }

        fn is_dual_stack(&self) -> bool {
            true
        }
    }

    #[test]
    fn stun_step_is_bounded_under_continuous_batches() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut stun_loop = StunLoop {
            io: FullIo { calls: calls.clone() },
            rx: RecvBatch::new(MAX_DATAGRAM_SIZE, BATCH),
            tx: SendBatch::new(MAX_DATAGRAM_SIZE, BATCH),
            responder: StunResponder::new(Clock::new(), LocalIps::default()),
            stats: Arc::new(StunStats::default()),
            dual_stack: true,
        };
        stun_loop.step().unwrap();
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::Relaxed),
            MAX_STUN_BATCHES_PER_STEP
        );
    }

    #[test]
    fn reply_matches_known_ipv4_layout() {
        let request = {
            let mut r = [0u8; stun::REQUEST_LEN];
            r[..2].copy_from_slice(&stun::MAGIC.to_be_bytes());
            r
        };
        assert!(stun::is_request(&request));
        let from = Endpoint::new("203.0.113.9".parse().unwrap(), 0x1234);
        let reply = reply_for(&request, from, |pad| pad.fill(0xAB)).unwrap();
        let mut expected = vec![203, 0, 113, 9, 0x12, 0x34];
        for byte in &mut expected {
            *byte ^= 0x20;
        }
        expected.extend_from_slice(&[0x66, 0x96]);
        expected.extend(std::iter::repeat_n(0xAB, 32));
        assert_eq!(&reply[..], &expected[..]);
        assert_eq!(reply.len(), 40);
    }

    #[test]
    fn reply_for_mapped_ipv4_uses_four_byte_address() {
        let request = {
            let mut r = [0u8; stun::REQUEST_LEN];
            r[..2].copy_from_slice(&stun::MAGIC.to_be_bytes());
            r
        };
        let v6_mapped: Ipv6Addr = "::ffff:198.51.100.7".parse().unwrap();
        let from = Endpoint::new(IpAddr::V6(v6_mapped), 4242);
        let reply = reply_for(&request, from, |pad| pad.fill(0)).unwrap();
        let mut ip_bytes = [198u8, 51, 100, 7];
        ip_bytes.iter_mut().for_each(|b| *b ^= 0x20);
        assert_eq!(&reply[..4], &ip_bytes[..]);
        assert_eq!(reply[4] ^ 0x20, (4242u16 >> 8) as u8);
        assert_eq!(reply[5] ^ 0x20, 4242u16 as u8);
        assert_eq!(&reply[6..8], &[0x66, 0x96]);
        assert!(reply[36..].iter().all(|&b| b == 0));
    }

    #[test]
    fn reply_for_ipv6_uses_sixteen_byte_address() {
        let request = {
            let mut r = [0u8; stun::REQUEST_LEN];
            r[..2].copy_from_slice(&stun::MAGIC.to_be_bytes());
            r
        };
        let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let reply = reply_for(&request, Endpoint::new(IpAddr::V6(ip), 1), |pad| pad.fill(0)).unwrap();
        let mut first = ip.octets();
        first.iter_mut().for_each(|b| *b ^= 0x20);
        assert_eq!(&reply[..16], &first[..]);
        assert_eq!(reply[16] ^ 0x20, 0);
        assert_eq!(reply[17] ^ 0x20, 1);
        assert_eq!(&reply[18..20], &[0x66, 0x96]);
        assert!(reply[32..].iter().all(|&b| b == 0));
    }

    #[test]
    fn malformed_and_invalid_endpoints_get_no_reply() {
        let mut request = [0u8; stun::REQUEST_LEN];
        request[..2].copy_from_slice(&stun::MAGIC.to_be_bytes());
        let public = Endpoint::new("8.8.8.8".parse().unwrap(), 1234);
        assert!(reply_for(&request[..47], public, |_| {}).is_none());
        assert!(
            reply_for(
                &request,
                Endpoint::new("127.0.0.1".parse().unwrap(), 1234),
                |_| {}
            )
            .is_none()
        );
        assert!(reply_for(&request, Endpoint::new("8.8.8.8".parse().unwrap(), 0), |_| {}).is_none());
        let mut wrong = request;
        wrong[1] = 0;
        assert!(reply_for(&wrong, public, |_| {}).is_none());
    }

    #[test]
    fn rate_limit_is_per_ip_and_resets_after_window() {
        let clock = Clock::new();
        let mut responder = StunResponder::new(clock, LocalIps::default());
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let other: IpAddr = "8.8.4.4".parse().unwrap();
        let now = clock.now_secs();
        for _ in 0..MAX_REQUESTS_PER_IP {
            assert!(responder.accept(ip, now));
        }
        assert!(!responder.accept(ip, now));
        assert!(responder.accept(other, now));
        assert!(responder.accept(ip, now + COUNTER_RESET_SECS));
        assert_eq!(responder.per_ip(ip), 1);
        assert_eq!(responder.per_ip(other), 0);
    }

    #[test]
    fn ipv6_same_64_shares_stun_quota() {
        let clock = Clock::new();
        let mut responder = StunResponder::new(clock, LocalIps::default());
        let now = clock.now_secs();
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let second: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        for _ in 0..10 {
            assert!(responder.accept(first, now));
            assert!(responder.accept(second, now));
        }
        assert!(!responder.accept(first, now));
        assert!(!responder.accept(second, now));
        assert_eq!(responder.per_ip(first), MAX_REQUESTS_PER_IP);
        assert!(responder.accept(other_prefix, now));
    }

    #[test]
    fn global_budget_refills_continuously_instead_of_hard_address_cap() {
        let clock = Clock::new();
        let mut responder = StunResponder::new(clock, LocalIps::default());
        let now = clock.now_secs();
        for index in 0..MAX_REPLIES_GLOBAL {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(index as u32 + 1));
            assert!(responder.accept(ip, now));
        }
        let newcomer = IpAddr::from(std::net::Ipv4Addr::new(203, 0, 113, 250));
        assert!(!responder.accept(newcomer, now));
        // Half a window of continuous refill restores part of the budget for a new source.
        assert!(responder.accept(newcomer, now + 30));
        assert!(responder.budget.key_count() <= 2 * MAX_REPLIES_GLOBAL as usize);
    }

    struct LocalRequestIo {
        payload: Vec<u8>,
        from: SocketAddr,
        sent: Vec<(SocketAddr, Vec<u8>)>,
        remaining: usize,
    }

    impl crate::transport::DatagramIo for LocalRequestIo {
        fn poll(&mut self, _timeout: Duration) -> io::Result<()> {
            Ok(())
        }

        fn recv_batch(&mut self, rx: &mut crate::transport::RecvBatch) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "empty"));
            }
            self.remaining -= 1;
            let capacity = rx.capacity();
            for index in 0..capacity {
                rx.slot_mut(index)[..self.payload.len()].copy_from_slice(&self.payload);
                rx.set_len(index, self.payload.len());
                rx.set_address(index, self.from);
            }
            Ok(capacity)
        }

        fn send_batch(&mut self, tx: &mut crate::transport::SendBatch) -> io::Result<usize> {
            for index in 0..tx.len() {
                let (payload, target) = tx.get(index);
                self.sent.push((target, payload.to_vec()));
            }
            let count = tx.len();
            tx.consume(count);
            Ok(count)
        }

        fn is_dual_stack(&self) -> bool {
            true
        }
    }

    #[test]
    fn stun_wire_loop_applies_local_exemption_to_real_requests() {
        let request = {
            let mut r = [0u8; stun::REQUEST_LEN];
            r[..2].copy_from_slice(&stun::MAGIC.to_be_bytes());
            r
        };
        let clock = Clock::new();
        let local_ip: IpAddr = "203.0.113.10".parse().unwrap();
        let remote_ip: IpAddr = "198.51.100.10".parse().unwrap();
        let mut responder = StunResponder::new(clock, LocalIps::from_ips([local_ip]));
        // Leave remote quota exhausted for the wire path.
        let now = clock.now_secs();
        for index in 0..(MAX_REPLIES_GLOBAL as u32) {
            let remote_ip = IpAddr::from(std::net::Ipv4Addr::from(index + 1));
            assert!(responder.accept(remote_ip, now));
        }
        assert!(!responder.accept(remote_ip, now));
        let local = format!("{local_ip}:40000").parse().unwrap();
        let io = LocalRequestIo {
            payload: request.to_vec(),
            from: local,
            sent: Vec::new(),
            remaining: 2,
        };
        let mut stun_loop = StunLoop {
            io,
            rx: RecvBatch::new(MAX_DATAGRAM_SIZE, BATCH),
            tx: SendBatch::new(MAX_DATAGRAM_SIZE, BATCH),
            responder,
            stats: Arc::new(StunStats::default()),
            dual_stack: true,
        };
        stun_loop.step().unwrap();
        assert_eq!(stun_loop.io.sent.len(), BATCH * 2);
        let sent = std::mem::take(&mut stun_loop.io.sent);
        assert!(
            sent.iter()
                .all(|(target, payload)| *target == local && payload.len() == stun::REPLY_LEN)
        );
        assert_eq!(
            stun_loop.responder.budget.global_count(),
            MAX_REPLIES_GLOBAL as u32
        );
        // Remote source is still rejected because the global budget is exhausted.
        stun_loop.io.payload = request.to_vec();
        stun_loop.io.from = format!("{remote_ip}:40000").parse().unwrap();
        stun_loop.io.remaining = 1;
        stun_loop.step().unwrap();
        assert!(stun_loop.io.sent.is_empty());
    }

    #[test]
    fn local_ip_is_exempt_from_stun_quota_and_global_budget() {
        let clock = Clock::new();
        let local: IpAddr = "192.0.2.10".parse().unwrap();
        let remote: IpAddr = "8.8.8.8".parse().unwrap();
        let now = clock.now_secs();
        let mut responder = StunResponder::new(
            clock,
            LocalIps::from_ips([
                local,
                "127.0.0.1".parse().unwrap(),
                "::1".parse().unwrap(),
                "::ffff:192.0.2.10".parse().unwrap(),
            ]),
        );
        for _ in 0..MAX_REQUESTS_PER_SOURCE * 4 {
            assert!(responder.accept(local, now));
            assert!(responder.accept("::ffff:192.0.2.10".parse().unwrap(), now));
            assert!(responder.accept("127.0.0.1".parse().unwrap(), now));
            assert!(responder.accept("::1".parse().unwrap(), now));
        }
        assert_eq!(responder.budget.global_count(), 0);
        assert_eq!(responder.per_ip(local), 0);
        for _ in 0..MAX_REQUESTS_PER_IP {
            assert!(responder.accept(remote, now));
        }
        assert!(!responder.accept(remote, now));
        assert!(responder.accept(local, now));
    }

    #[test]
    fn local_ip_still_requires_positive_stun_limits() {
        let clock = Clock::new();
        let local: IpAddr = "192.0.2.10".parse().unwrap();
        let remote: IpAddr = "8.8.8.8".parse().unwrap();
        let local_ips = LocalIps::from_ips([local, "127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]);
        let mut zero = ReplyBudget::new(0, 0, local_ips.clone());
        assert!(!zero.try_acquire(local, 0));
        assert!(!zero.try_acquire(remote, 0));
        let mut zero_global = ReplyBudget::new(MAX_REQUESTS_PER_SOURCE, 0, local_ips);
        assert!(!zero_global.try_acquire("::1".parse().unwrap(), 0));
        assert!(!zero_global.try_acquire(remote, 0));
        let mut responder = StunResponder::new(
            clock,
            LocalIps::from_ips([
                local,
                "127.0.0.1".parse().unwrap(),
                "::1".parse().unwrap(),
                "::ffff:192.0.2.10".parse().unwrap(),
            ]),
        );
        assert!(responder.accept(local, 0));
        assert!(responder.accept("127.0.0.1".parse().unwrap(), 0));
        assert!(responder.accept("::1".parse().unwrap(), 0));
        assert!(responder.accept(remote, 0));
    }
}
