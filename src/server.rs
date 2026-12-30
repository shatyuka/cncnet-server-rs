//! Server assembly and data-plane loops.
//!
//! Each tunnel protocol runs on a dedicated thread owning its UDP socket,
//! engine state and batch buffers.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::clock::Clock;
use crate::config::{MATCHMAKING_CLEANUP_INTERVAL_SECS, Settings};
use crate::engine::v2::{Reservation, V2Engine};
use crate::engine::v3::V3Engine;
use crate::engine::{Action, Engine, MaintenanceFlag};
use crate::host::Shutdown;
use crate::local_ip::LocalIps;
use crate::protocol::Endpoint;
use crate::transport::{
    BATCH_SIZE, Backend, BatchStats, DatagramIo, DatagramSocket, IDLE_POLL, RecvBatch, SendBatch, StopFlag,
};

// Leave the receive loop regularly so controls, expiry and stop flags run.
pub(crate) const MAX_RECV_BATCHES_PER_STEP: usize = 8;
// Bound synchronous control-plane waits; callers map timeouts to unavailable.
pub(crate) const CONTROL_RPC_TIMEOUT: Duration = Duration::from_millis(250);
const RESERVE_DEADLINE_MARGIN: Duration = Duration::from_millis(50);

#[derive(Debug, Default)]
pub struct TunnelStats {
    pub received: AtomicU64,
    pub forwarded: AtomicU64,
    pub replied: AtomicU64,
    pub sent: AtomicU64,
    pub dropped_forward: AtomicU64,
    pub dropped_reply: AtomicU64,
    pub io_errors: AtomicU64,
}

impl TunnelStats {
    fn record(&self, stats: &BatchStats) {
        self.received.fetch_add(stats.received as u64, Ordering::Relaxed);
        self.forwarded
            .fetch_add(stats.forwarded as u64, Ordering::Relaxed);
        self.replied.fetch_add(stats.replied as u64, Ordering::Relaxed);
        self.sent.fetch_add(stats.sent as u64, Ordering::Relaxed);
        self.dropped_forward
            .fetch_add(stats.dropped_forward as u64, Ordering::Relaxed);
        self.dropped_reply
            .fetch_add(stats.dropped_reply as u64, Ordering::Relaxed);
    }
}

#[derive(Debug)]
pub enum Control {
    Reserve {
        clients: i64,
        requester: IpAddr,
        deadline: Instant,
        reply: SyncSender<Reservation>,
    },
    Count {
        reply: SyncSender<usize>,
    },
    ExpireAndCount {
        reply: SyncSender<usize>,
    },
    Wake,
}

pub struct DataPlaneLoop<E: Engine, IO: DatagramIo> {
    engine: E,
    clock: Clock,
    io: IO,
    rx: RecvBatch,
    tx: SendBatch,
    max_packet_size: usize,
    dual_stack: bool,
}

impl<E: Engine, IO: DatagramIo> DataPlaneLoop<E, IO> {
    pub fn new<F>(engine: E, clock: Clock, max_packet_size: usize, build_io: F) -> io::Result<Self>
    where
        F: FnOnce(&mut RecvBatch, &SendBatch) -> io::Result<IO>,
    {
        let mut rx = RecvBatch::new(max_packet_size, BATCH_SIZE);
        let tx = SendBatch::new(max_packet_size, BATCH_SIZE);
        let io = build_io(&mut rx, &tx)?;
        let dual_stack = io.is_dual_stack();
        Ok(Self {
            engine,
            clock,
            io,
            rx,
            tx,
            max_packet_size,
            dual_stack,
        })
    }

    pub fn engine(&self) -> &E {
        &self.engine
    }

    pub fn engine_mut(&mut self) -> &mut E {
        &mut self.engine
    }

    pub fn dispatch(&mut self, count: usize, now_secs: u64) -> BatchStats {
        let mut stats = BatchStats {
            received: count,
            ..BatchStats::default()
        };
        for index in 0..count {
            let Some(endpoint) = self.endpoint(index) else {
                continue;
            };
            let len = self.rx.slot_len(index);
            if len > self.max_packet_size {
                continue;
            }
            let action = self
                .engine
                .handle(&self.rx.slot(index)[..len], endpoint, now_secs);
            let (payload_len, target) = match action {
                Action::None => continue,
                Action::Forward(destination) => (len, destination),
                Action::Echo(n) => (len.min(n), endpoint),
            };
            let target_addr = socket_addr_for(target, self.dual_stack);
            let payload = &self.rx.slot(index)[..payload_len];
            let is_reply = matches!(action, Action::Echo(_));
            let pushed = if is_reply {
                self.tx.push_reply(payload, target_addr)
            } else {
                self.tx.push(payload, target_addr)
            };
            match (pushed, is_reply) {
                (true, true) => stats.replied += 1,
                (true, false) => stats.forwarded += 1,
                (false, true) => stats.dropped_reply += 1,
                (false, false) => stats.dropped_forward += 1,
            }
        }
        stats
    }

    pub fn flush(&mut self, stats: &mut BatchStats) {
        if self.tx.is_empty() {
            return;
        }
        for _ in 0..self.tx.capacity() {
            let before = self.tx.len();
            match self.io.send_batch(&mut self.tx) {
                Ok(sent) => {
                    let accepted = sent.min(before);
                    stats.sent += accepted;
                    if accepted == 0 || self.tx.is_empty() {
                        break;
                    }
                }
                Err(err) => {
                    tracing::debug!(target: "cncnet_server::transport", error = %err, "batch send failed");
                    break;
                }
            }
        }
        if !self.tx.is_empty() {
            let replies = self.tx.reply_count();
            stats.dropped_reply += replies;
            stats.dropped_forward += self.tx.len().saturating_sub(replies);
            self.tx.clear();
        }
    }

    #[inline]
    fn endpoint(&self, index: usize) -> Option<Endpoint> {
        let addr = self.rx.address(index);
        if addr.port() == 0 && addr.ip().is_unspecified() {
            None
        } else {
            Some(Endpoint::from_socket_addr(addr))
        }
    }

    pub fn step(&mut self, wait: Duration) -> io::Result<BatchStats> {
        self.io.poll(wait)?;
        let mut total = BatchStats::default();
        for _ in 0..MAX_RECV_BATCHES_PER_STEP {
            let received = match self.io.recv_batch(&mut self.rx) {
                Ok(n) => n.min(self.rx.capacity()),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(err) => return Err(err),
            };
            if received == 0 {
                break;
            }
            let now_secs = self.clock.now_secs();
            let mut stats = self.dispatch(received, now_secs);
            self.flush(&mut stats);
            total.received += stats.received;
            total.forwarded += stats.forwarded;
            total.replied += stats.replied;
            total.sent += stats.sent;
            total.dropped_forward += stats.dropped_forward;
            total.dropped_reply += stats.dropped_reply;
            if received < self.rx.capacity() {
                break;
            }
        }
        Ok(total)
    }

    pub fn expire(&mut self) -> usize {
        let now = self.clock.now_secs();
        self.engine.expire(now)
    }
}

/// Converts an endpoint into a socket address for a dual-stack socket.
#[cfg(test)]
pub fn socket_addr(endpoint: Endpoint) -> SocketAddr {
    socket_addr_for(endpoint, true)
}

/// Converts an endpoint into a socket address matching the bound socket family.
/// IPv4 is mapped to IPv4-mapped IPv6 only for dual-stack sockets; an
/// IPv4-only socket must receive plain IPv4 targets.
pub fn socket_addr_for(endpoint: Endpoint, dual_stack: bool) -> SocketAddr {
    match endpoint.ip {
        std::net::IpAddr::V4(v4) if dual_stack => {
            SocketAddr::new(std::net::IpAddr::V6(v4.to_ipv6_mapped()), endpoint.port)
        }
        ip => SocketAddr::new(ip, endpoint.port),
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::ExpirySchedule;

    #[test]
    fn first_tick_is_at_100ms_then_interval() {
        let mut schedule = ExpirySchedule::new(1_000, 3);
        assert!(!schedule.is_due(1_099));
        assert!(schedule.is_due(1_100));
        assert!(!schedule.is_due(1_101));
        assert!(!schedule.is_due(4_099));
        assert!(schedule.is_due(4_100));
        assert!(!schedule.is_due(4_200));
        assert!(schedule.is_due(7_100));
    }

    #[test]
    fn missed_periods_do_not_pile_up() {
        let mut schedule = ExpirySchedule::new(0, 1);
        assert!(schedule.is_due(100));
        assert!(schedule.is_due(3_600));
        assert!(!schedule.is_due(3_601));
        assert!(schedule.is_due(4_100));
    }

    #[test]
    fn zero_interval_is_clamped_to_one_second() {
        let mut schedule = ExpirySchedule::new(0, 0);
        assert!(schedule.is_due(100));
        assert!(!schedule.is_due(1_099));
        assert!(schedule.is_due(1_100));
    }
}

/// Housekeeping cadence for one tunnel engine.
#[derive(Debug, Clone, Copy)]
pub struct ExpirySchedule {
    next_due_millis: u64,
    interval_millis: u64,
    armed: bool,
}

impl ExpirySchedule {
    pub fn new(now_millis: u64, interval_secs: u64) -> Self {
        let interval = interval_secs.max(1) * 1000;
        let first = now_millis + 100;
        Self {
            next_due_millis: first,
            interval_millis: interval,
            armed: false,
        }
    }

    pub fn is_due(&mut self, now_millis: u64) -> bool {
        if now_millis < self.next_due_millis {
            return false;
        }
        if !self.armed {
            self.armed = true;
            self.next_due_millis = now_millis + self.interval_millis;
            return true;
        }
        let behind = (now_millis - self.next_due_millis) / self.interval_millis + 1;
        self.next_due_millis += behind * self.interval_millis;
        true
    }
}

pub struct Datapath {
    pub stop: StopFlag,
    pub thread: JoinHandle<()>,
    pub dual_stack: bool,
    control: Sender<Control>,
}

impl Datapath {
    pub fn stop_now(&self) {
        self.stop.stop();
    }

    pub fn join(self) -> thread::Result<()> {
        self.thread.join()
    }
}

pub trait HandlesControl {
    fn handle_control(&mut self, control: Control, now_secs: u64);
}

impl HandlesControl for V3Engine {
    fn handle_control(&mut self, control: Control, now_secs: u64) {
        let _ = now_secs;
        match control {
            Control::ExpireAndCount { reply } => {
                let _ = reply.send(self.expire(now_secs));
            }
            Control::Count { reply } => {
                let _ = reply.send(self.client_count());
            }
            Control::Reserve { reply, .. } => {
                let _ = reply.send(Reservation::InvalidCount);
            }
            Control::Wake => {}
        }
    }
}

impl HandlesControl for V2Engine {
    fn handle_control(&mut self, control: Control, now_secs: u64) {
        match control {
            Control::Reserve {
                clients,
                requester,
                deadline,
                reply,
            } => {
                if Instant::now() >= deadline {
                    let _ = reply.send(Reservation::Unavailable);
                    return;
                }
                let reservation = self.reserve(clients, requester);
                if let Err(mpsc::SendError(reservation)) = reply.send(reservation)
                    && let Reservation::Granted(ids) = reservation
                {
                    self.cancel_reservation(&ids, requester);
                }
            }
            Control::Count { reply } => {
                let _ = reply.send(self.occupied());
            }
            Control::ExpireAndCount { reply } => {
                let _ = reply.send(self.expire(now_secs));
            }
            Control::Wake => {}
        }
    }
}

struct DatapathConfig<'a> {
    name: &'a str,
    clock: Clock,
    max_packet_size: usize,
    stop: StopFlag,
    stats: Arc<TunnelStats>,
    expire_interval_secs: u64,
}

fn spawn_datapath<E, F>(
    config: DatapathConfig<'_>,
    engine: E,
    build_io: F,
    dual_stack: bool,
) -> io::Result<Datapath>
where
    E: Engine + HandlesControl + Send + 'static,
    F: FnOnce(&mut RecvBatch, &SendBatch) -> io::Result<Backend> + Send + 'static,
{
    let (control_tx, control_rx): (Sender<Control>, Receiver<Control>) = mpsc::channel();
    let thread_name = config.name.to_string();
    let thread_stop = config.stop.clone();
    let (ready_tx, ready_rx) = mpsc::sync_channel::<io::Result<()>>(1);
    let thread_stats = config.stats.clone();
    let clock = config.clock;
    let max_packet_size = config.max_packet_size;
    let expire_interval_secs = config.expire_interval_secs;
    let thread = thread::Builder::new().name(thread_name).spawn(move || {
        let mut plane = match DataPlaneLoop::new(engine, clock, max_packet_size, build_io) {
            Ok(plane) => {
                let _ = ready_tx.send(Ok(()));
                plane
            }
            Err(err) => {
                let _ = ready_tx.send(Err(err));
                return;
            }
        };
        let mut schedule = ExpirySchedule::new(clock.now_millis(), expire_interval_secs);
        let mut last_error_log = Instant::now() - Duration::from_secs(10);
        while !thread_stop.is_stopped() {
            while let Ok(control) = control_rx.try_recv() {
                let now = clock.now_secs();
                match control {
                    Control::ExpireAndCount { reply } => {
                        let _ = reply.send(plane.expire());
                    }
                    Control::Wake => {}
                    other => plane.engine_mut().handle_control(other, now),
                }
            }
            match plane.step(IDLE_POLL) {
                Ok(batch) => thread_stats.record(&batch),
                Err(err) => {
                    thread_stats.io_errors.fetch_add(1, Ordering::Relaxed);
                    if last_error_log.elapsed() >= Duration::from_secs(1) {
                        last_error_log = Instant::now();
                        tracing::warn!(target: "cncnet_server::transport", error = %err, "datagram loop I/O error");
                    }
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
            }
            if schedule.is_due(clock.now_millis()) {
                plane.expire();
            }
        }
        while let Ok(control) = control_rx.try_recv() {
            let now = clock.now_secs();
            match control {
                Control::Wake => {}
                other => plane.engine_mut().handle_control(other, now),
            }
        }
    })?;
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(Datapath {
            stop: config.stop,
            thread,
            dual_stack,
            control: control_tx,
        }),
        Ok(Err(err)) => {
            let _ = thread.join();
            Err(err)
        }
        Err(_) => {
            let _ = thread.join();
            Err(io::Error::other("data-plane thread failed to start"))
        }
    }
}

pub fn start_v3(settings: &Settings, shared: &Arc<Shared>) -> io::Result<Datapath> {
    let clock = Clock::new();
    let socket = DatagramSocket::bind(
        settings.tunnel_v3_port,
        default_recv_buffer(settings),
        default_send_buffer(settings),
    )?;
    let port = socket.local_addr()?.port();
    let dual_stack = socket.is_dual_stack();
    let engine = V3Engine::new(
        settings,
        shared.maintenance_v3.clone(),
        clock.now_secs(),
        shared.local_ips.clone(),
    );
    let datapath = spawn_datapath(
        DatapathConfig {
            name: "cncnet-v3",
            clock,
            max_packet_size: settings.max_packet_size,
            stop: StopFlag::new(),
            stats: shared.stats_v3.clone(),
            expire_interval_secs: settings.master_announce_interval as u64,
        },
        engine,
        move |rx, tx| Backend::new(socket, rx, tx),
        dual_stack,
    )?;
    tracing::info!(
        target: "cncnet_server::server",
        "V3 Tunnel UDP server started on port {port} ({}).",
        if dual_stack { "dual-stack" } else { "IPv4-only" }
    );
    Ok(datapath)
}

pub fn start_v4(settings: &Settings, shared: &Arc<Shared>) -> io::Result<Datapath> {
    let clock = Clock::new();
    let socket = DatagramSocket::bind(
        settings.tunnel_v4_port,
        default_recv_buffer(settings),
        default_send_buffer(settings),
    )?;
    let port = socket.local_addr()?.port();
    let dual_stack = socket.is_dual_stack();
    let engine = V3Engine::new_matchmaking(
        settings,
        MaintenanceFlag::new(),
        clock.now_secs(),
        shared.local_ips.clone(),
    );
    let datapath = spawn_datapath(
        DatapathConfig {
            name: "cncnet-v4",
            clock,
            max_packet_size: settings.max_packet_size,
            stop: StopFlag::new(),
            stats: shared.stats_v4.clone(),
            expire_interval_secs: MATCHMAKING_CLEANUP_INTERVAL_SECS,
        },
        engine,
        move |rx, tx| Backend::new(socket, rx, tx),
        dual_stack,
    )?;
    tracing::info!(
        target: "cncnet_server::server",
        "V4 matchmaking UDP server started on port {port} ({}).",
        if dual_stack { "dual-stack" } else { "IPv4-only" }
    );
    Ok(datapath)
}

pub fn start_v2(settings: &Settings, shared: &Arc<Shared>) -> io::Result<Datapath> {
    let clock = Clock::new();
    let socket = DatagramSocket::bind(
        settings.tunnel_v2_port,
        default_recv_buffer(settings),
        default_send_buffer(settings),
    )?;
    let port = socket.local_addr()?.port();
    let dual_stack = socket.is_dual_stack();
    let engine = V2Engine::new(
        settings,
        shared.maintenance_v2.clone(),
        clock,
        shared.local_ips.clone(),
    );
    let datapath = spawn_datapath(
        DatapathConfig {
            name: "cncnet-v2",
            clock,
            max_packet_size: settings.max_packet_size,
            stop: StopFlag::new(),
            stats: shared.stats_v2.clone(),
            expire_interval_secs: settings.master_announce_interval as u64,
        },
        engine,
        move |rx, tx| Backend::new(socket, rx, tx),
        dual_stack,
    )?;
    tracing::info!(
        target: "cncnet_server::server",
        "V2 Tunnel UDP server started on port {port} ({}).",
        if dual_stack { "dual-stack" } else { "IPv4-only" }
    );
    Ok(datapath)
}

fn default_recv_buffer(settings: &Settings) -> Option<usize> {
    if settings.max_packet_size > crate::transport::MAX_DATAGRAM {
        return None;
    }
    Some((settings.max_packet_size * BATCH_SIZE * 8).clamp(1 << 20, 16 << 20))
}

fn default_send_buffer(settings: &Settings) -> Option<usize> {
    if settings.max_packet_size > crate::transport::MAX_DATAGRAM {
        return None;
    }
    Some((settings.max_packet_size * BATCH_SIZE * 4).clamp(512 << 10, 8 << 20))
}

pub struct Shared {
    pub settings: Settings,
    pub shutdown: Shutdown,
    pub maintenance_v2: MaintenanceFlag,
    pub maintenance_v3: MaintenanceFlag,
    pub stats_v2: Arc<TunnelStats>,
    pub stats_v3: Arc<TunnelStats>,
    pub stats_v4: Arc<TunnelStats>,
    pub local_ips: LocalIps,
}

impl Shared {
    pub fn new(settings: Settings, shutdown: Shutdown) -> Arc<Self> {
        let local_ips = if settings.local_ip_exempt {
            LocalIps::discover()
        } else {
            crate::local_ip::disabled()
        };
        Arc::new(Self {
            settings,
            shutdown,
            maintenance_v2: MaintenanceFlag::new(),
            maintenance_v3: MaintenanceFlag::new(),
            stats_v2: Arc::new(TunnelStats::default()),
            stats_v3: Arc::new(TunnelStats::default()),
            stats_v4: Arc::new(TunnelStats::default()),
            local_ips,
        })
    }
}

use crate::heartbeat::{self, Counters, HttpAnnouncer};
use crate::http;
use crate::stun;

/// Parses arguments and runs until a termination signal.
pub fn run_from_args(args: &[String], shutdown: Option<Shutdown>) -> Result<(), String> {
    let outcome = crate::cli::parse(args)?;
    let settings = match outcome {
        crate::cli::CliOutcome::Help(text) | crate::cli::CliOutcome::Version(text) => {
            print!("{text}");
            return Ok(());
        }
        crate::cli::CliOutcome::Run(settings) => settings,
    };
    run(settings, shutdown)
}

/// Starts enabled services and blocks until shutdown or thread failure.
fn run_services(
    settings: Settings,
    external_shutdown: Option<Shutdown>,
    guard: &mut ServiceGuard,
) -> Result<(), String> {
    crate::logging::init(&settings);
    let install_signals = external_shutdown.is_none();
    let shutdown = external_shutdown.unwrap_or_default();
    if install_signals {
        crate::host::install_signal_handlers(shutdown.clone())
            .map_err(|e| format!("failed to install signal handlers: {e}"))?;
    }
    tracing::info!(target: "cncnet_server::server", "Server {} starting.", settings.name);
    let shared = Shared::new(settings.clone(), shutdown.clone());
    if settings.local_ip_exempt && !shared.local_ips.is_empty() {
        let addresses = shared
            .local_ips
            .addresses()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        tracing::info!(
            target: "cncnet_server::server",
            "Local IP rate-limit exemptions enabled for: {addresses}"
        );
    }

    guard.v2 = if settings.tunnel_v2_enabled {
        Some(start_v2(&settings, &shared).map_err(|e| {
            format!(
                "failed to start V2 tunnel on UDP {}: {e}",
                settings.tunnel_v2_port
            )
        })?)
    } else {
        None
    };
    guard.v3 = if settings.tunnel_v3_enabled {
        Some(start_v3(&settings, &shared).map_err(|e| {
            format!(
                "failed to start V3 tunnel on UDP {}: {e}",
                settings.tunnel_v3_port
            )
        })?)
    } else {
        None
    };
    guard.v4 = if settings.tunnel_v4_enabled {
        Some(start_v4(&settings, &shared).map_err(|e| {
            format!(
                "failed to start V4 matchmaking server on UDP {}: {e}",
                settings.tunnel_v4_port
            )
        })?)
    } else {
        None
    };

    if let Some(v2path) = guard.v2.as_ref() {
        let context = http::ControlContext::new(
            settings.clone(),
            shared.maintenance_v2.clone(),
            v2path.handle(),
            shared.local_ips.clone(),
        );
        let server = http::start(context).map_err(|e| format!("failed to start V2 HTTP endpoint: {e}"))?;
        guard.http = Some(server);
    }

    if settings.peer_to_peer {
        match stun::start(settings.stun_port, Clock::new(), shared.local_ips.clone()) {
            Ok(server) => guard.stun.push(server),
            Err(err) => {
                tracing::error!(target: "cncnet_server::server", "PeerToPeer UDP server failed on port {}: {err}", settings.stun_port)
            }
        }
    }

    let mut announcements = Vec::new();
    if let Some(path) = guard.v2.as_ref() {
        announcements.push(heartbeat::Announcement {
            version: heartbeat::Version::V2,
            port: settings.tunnel_v2_port,
            dual_stack: path.dual_stack,
        });
    }
    if let Some(path) = guard.v3.as_ref() {
        announcements.push(heartbeat::Announcement {
            version: heartbeat::Version::V3,
            port: settings.tunnel_v3_port,
            dual_stack: path.dual_stack,
        });
    }
    if let Some(path) = guard.v4.as_ref() {
        announcements.push(heartbeat::Announcement {
            version: heartbeat::Version::V4,
            port: settings.tunnel_v4_port,
            dual_stack: path.dual_stack,
        });
    }
    if settings.master_announce && !announcements.is_empty() {
        let v2counter = guard.v2.as_ref().map(Datapath::handle);
        let v3counter = guard.v3.as_ref().map(Datapath::handle);
        let v4counter = guard.v4.as_ref().map(Datapath::handle);
        let mflag2 = shared.maintenance_v2.clone();
        let mflag3 = shared.maintenance_v3.clone();
        let sample = move || {
            let v2_clients = sample_client_count(v2counter.as_ref(), 2);
            let v3_clients = sample_client_count(v3counter.as_ref(), 3);
            let v4_clients = sample_client_count(v4counter.as_ref(), 4);
            Counters {
                v2_clients,
                v3_clients,
                v4_clients,
                v2_maintenance: mflag2.load(),
                v3_maintenance: mflag3.load(),
            }
        };
        let hb_settings = Arc::new(settings.clone());
        let hb_shutdown = shutdown.clone();
        let announcer: Box<dyn heartbeat::Announcer> = Box::new(HttpAnnouncer::for_settings(&settings));
        let handle_announcements = announcements.clone();
        let handle = thread::Builder::new()
            .name("cncnet-heartbeat".to_string())
            .spawn(move || {
                heartbeat::run_with_family(
                    hb_settings,
                    &handle_announcements,
                    announcer,
                    sample,
                    hb_shutdown,
                    true,
                )
            })
            .map_err(|e| format!("failed to start heartbeat thread: {e}"))?;
        guard.heartbeat = Some(handle);
    }

    tracing::info!(target: "cncnet_server::server", "Server {} started.", settings.name);
    crate::host::notify_ready();

    loop {
        if shutdown.requested() {
            break;
        }
        let failed = [guard.v2.as_ref(), guard.v3.as_ref(), guard.v4.as_ref()]
            .into_iter()
            .flatten()
            .any(|path| path.is_finished());
        let control_failed = guard.http.as_ref().is_some_and(http::HttpServer::is_finished)
            || guard.stun.iter().any(stun::StunServer::is_finished)
            || guard
                .heartbeat
                .as_ref()
                .is_some_and(thread::JoinHandle::is_finished);
        if failed || control_failed {
            shutdown.request();
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    tracing::info!(target: "cncnet_server::server", "Server {} stopping.", settings.name);
    crate::host::notify_stopping();

    let thread_error = guard.stop_all();
    tracing::info!(target: "cncnet_server::server", "Server {} stopped.", settings.name);
    if thread_error {
        Err("a data-plane thread panicked".to_string())
    } else {
        Ok(())
    }
}

/// Stops and joins every service started by `run`.
struct ServiceGuard {
    v2: Option<Datapath>,
    v3: Option<Datapath>,
    v4: Option<Datapath>,
    http: Option<http::HttpServer>,
    stun: Vec<stun::StunServer>,
    heartbeat: Option<thread::JoinHandle<()>>,
}

impl ServiceGuard {
    fn stop_all(&mut self) -> bool {
        for path in [self.v2.as_ref(), self.v3.as_ref(), self.v4.as_ref()]
            .into_iter()
            .flatten()
        {
            path.stop_now();
            path.wake();
        }
        if let Some(server) = self.http.take() {
            server.stop_and_join();
        }
        for server in self.stun.drain(..) {
            server.stop_and_join();
        }
        if let Some(handle) = self.heartbeat.take() {
            let _ = handle.join();
        }
        let mut thread_error = false;
        if let Some(path) = self.v2.take()
            && path.join().is_err()
        {
            thread_error = true;
        }
        if let Some(path) = self.v3.take()
            && path.join().is_err()
        {
            thread_error = true;
        }
        if let Some(path) = self.v4.take()
            && path.join().is_err()
        {
            thread_error = true;
        }
        thread_error
    }
}

pub fn run(settings: Settings, external_shutdown: Option<Shutdown>) -> Result<(), String> {
    let mut guard = ServiceGuard {
        v2: None,
        v3: None,
        v4: None,
        http: None,
        stun: Vec::new(),
        heartbeat: None,
    };
    let result = run_services(settings, external_shutdown, &mut guard);
    let _ = guard.stop_all();
    result
}

#[derive(Clone)]
pub struct DatapathHandle {
    control: Sender<Control>,
}

impl DatapathHandle {
    #[cfg(test)]
    pub fn from_sender(control: Sender<Control>) -> Self {
        Self { control }
    }
}

impl Datapath {
    pub fn handle(&self) -> DatapathHandle {
        DatapathHandle {
            control: self.control.clone(),
        }
    }

    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    fn wake(&self) {
        let _ = self.control.send(Control::Wake);
    }
}

impl DatapathHandle {
    pub fn reserve_lobby(&self, clients: i64, requester: IpAddr) -> Reservation {
        let started = Instant::now();
        let caller_deadline = started + CONTROL_RPC_TIMEOUT;
        let data_deadline = started + CONTROL_RPC_TIMEOUT.saturating_sub(RESERVE_DEADLINE_MARGIN);
        let (reply, response) = mpsc::sync_channel(1);
        if self
            .control
            .send(Control::Reserve {
                clients,
                requester,
                deadline: data_deadline,
                reply,
            })
            .is_err()
        {
            return Reservation::Unavailable;
        }
        let remaining = caller_deadline.saturating_duration_since(Instant::now());
        response
            .recv_timeout(remaining)
            .unwrap_or(Reservation::Unavailable)
    }

    pub fn control_count(&self) -> Option<usize> {
        let (reply, response) = mpsc::sync_channel(1);
        if self.control.send(Control::Count { reply }).is_err() {
            return None;
        }
        response.recv_timeout(CONTROL_RPC_TIMEOUT).ok()
    }

    pub fn expire_and_count(&self) -> Option<usize> {
        let (reply, response) = mpsc::sync_channel(1);
        if self.control.send(Control::ExpireAndCount { reply }).is_err() {
            return None;
        }
        response.recv_timeout(CONTROL_RPC_TIMEOUT).ok()
    }
}

fn sample_client_count(handle: Option<&DatapathHandle>, version: u8) -> usize {
    match handle.and_then(DatapathHandle::expire_and_count) {
        Some(count) => count,
        None => {
            if handle.is_some() {
                tracing::warn!(
                    target: "cncnet_server::server",
                    version,
                    "Timed out sampling tunnel clients."
                );
            }
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(windows))]
    use std::net::Ipv6Addr;
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};

    #[test]
    fn control_rpc_times_out_when_datapath_is_unresponsive() {
        let (tx, rx) = mpsc::channel::<Control>();
        let handle = DatapathHandle::from_sender(tx);
        let requester: IpAddr = "198.51.100.10".parse().unwrap();

        let started = Instant::now();
        assert!(matches!(
            handle.reserve_lobby(2, requester),
            Reservation::Unavailable
        ));
        let elapsed = started.elapsed();
        assert!(elapsed >= CONTROL_RPC_TIMEOUT);
        assert!(elapsed < CONTROL_RPC_TIMEOUT + Duration::from_secs(5));
        assert!(handle.control_count().is_none());
        assert!(handle.expire_and_count().is_none());

        drop(rx);
        assert!(matches!(
            handle.reserve_lobby(2, requester),
            Reservation::Unavailable
        ));
        assert!(handle.control_count().is_none());
        assert!(handle.expire_and_count().is_none());
    }

    #[test]
    fn reserve_timeout_does_not_allocate_slots() {
        let settings = Settings::default();
        let clock = Clock::new();
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), clock);
        let (tx, rx) = mpsc::channel::<Control>();
        let worker = thread::spawn(move || {
            let Ok(control) = rx.recv() else {
                return 0;
            };
            thread::sleep(CONTROL_RPC_TIMEOUT + Duration::from_millis(80));
            engine.handle_control(control, clock.now_secs());
            engine.occupied()
        });
        let handle = DatapathHandle::from_sender(tx);
        let requester: IpAddr = "198.51.100.10".parse().unwrap();
        assert!(matches!(
            handle.reserve_lobby(2, requester),
            Reservation::Unavailable
        ));
        assert_eq!(worker.join().expect("worker thread"), 0);
    }

    #[test]
    fn reserve_reply_failure_rolls_back_slots() {
        let settings = Settings::default();
        let mut engine = V2Engine::new_isolated(&settings, MaintenanceFlag::new(), Clock::new());
        let (reply, response) = mpsc::sync_channel(1);
        drop(response);
        engine.handle_control(
            Control::Reserve {
                clients: 2,
                requester: "198.51.100.10".parse().unwrap(),
                deadline: Instant::now() + Duration::from_secs(1),
                reply,
            },
            0,
        );
        assert_eq!(engine.occupied(), 0);
    }

    #[test]
    fn socket_addr_for_maps_ipv4_only_when_dual_stack() {
        let v4: Endpoint = Endpoint::new("198.51.100.10".parse().unwrap(), 40000);
        let v6: Endpoint = Endpoint::new("2001:db8::1".parse().unwrap(), 40000);
        assert_eq!(
            socket_addr_for(v4, false),
            "198.51.100.10:40000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            socket_addr_for(v4, true),
            "[::ffff:198.51.100.10]:40000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            socket_addr_for(v6, false),
            "[2001:db8::1]:40000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            socket_addr_for(v6, true),
            "[2001:db8::1]:40000".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn http_start_failure_returns_error_and_releases_started_tunnels() {
        let occupied_v4 = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("occupy tcp port");
        let port = occupied_v4.local_addr().expect("addr").port();
        #[cfg(not(windows))]
        let _occupied_v6 = TcpListener::bind((Ipv6Addr::UNSPECIFIED, 0))
            .ok()
            .map(|listener| {
                if listener.local_addr().expect("addr").port() == port {
                    listener
                } else {
                    match TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)) {
                        Ok(bound) => bound,
                        Err(_) => listener,
                    }
                }
            });
        let settings = Settings {
            name: "startup-failure".to_string(),
            tunnel_v3_port: 0,
            tunnel_v2_port: port,
            master_announce: false,
            peer_to_peer: false,
            announce_ipv4: false,
            announce_ipv6: false,
            ..Settings::default()
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            let result = run(settings, Some(Shutdown::new()));
            let _ = tx.send(result);
        });
        let result = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("startup failure must not hang");
        assert!(result.is_err(), "HTTP bind failure must return an error");
        handle.join().expect("server thread");
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).expect("V2 UDP port released");
    }

    #[test]
    fn v4_disabled_does_not_bind() {
        let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        let settings = Settings {
            name: "relay-only".to_string(),
            tunnel_v3_enabled: false,
            tunnel_v2_enabled: false,
            peer_to_peer: false,
            master_announce: false,
            tunnel_v4_enabled: false,
            tunnel_v4_port: port,
            announce_ipv4: false,
            announce_ipv6: false,
            ..Settings::default()
        };
        // If V4 were started despite being disabled it could not bind this occupied port.
        let _guard_socket = probe;
        let shutdown = Shutdown::new();
        let stop = shutdown.clone();
        let handle = thread::spawn(move || run(settings, Some(shutdown)));
        thread::sleep(Duration::from_millis(100));
        stop.request();
        let result = handle.join().expect("server thread");
        assert!(result.is_ok(), "unexpected run error: {result:?}");
    }

    #[test]
    fn v4_start_failure_returns_error_and_releases_started_tunnels() {
        let occupied = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("occupy udp port");
        let port = occupied.local_addr().unwrap().port();
        #[cfg(not(windows))]
        let _occupied_v6 = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, port)).ok();
        let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let free_v3 = probe.local_addr().unwrap().port();
        drop(probe);
        let settings = Settings {
            name: "v4-failure".to_string(),
            tunnel_v3_port: free_v3,
            tunnel_v2_port: 0,
            tunnel_v4_enabled: true,
            tunnel_v4_port: port,
            master_announce: false,
            peer_to_peer: false,
            announce_ipv4: false,
            announce_ipv6: false,
            ..Settings::default()
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            let _ = tx.send(run(settings, Some(Shutdown::new())));
        });
        let result = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("startup failure must not hang");
        assert!(
            result
                .unwrap_err()
                .contains("failed to start V4 matchmaking server")
        );
        handle.join().expect("server thread");
        UdpSocket::bind((Ipv4Addr::UNSPECIFIED, free_v3))
            .expect("V3 UDP port released after V4 bind failure");
    }
}
