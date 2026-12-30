//! V2 HTTP control endpoint:
//!
//! * `GET /maintenance[/{password}]` — enable maintenance mode
//! * `GET /status` — free/used slot counters
//! * `GET /request?clients=N` — reserve 2..8 tunnel ids, returns `[id,...]`

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use socket2::{Domain, Socket, Type};

use crate::config::Settings;
use crate::engine::IpCounter;
use crate::engine::MaintenanceFlag;
use crate::engine::v2::{MAX_REQUESTS_GLOBAL, Reservation};
use crate::local_ip::LocalIps;
use crate::server::DatapathHandle;

pub(crate) const MAX_CONCURRENT_CONTROL_RPCS: usize = 32;
pub(crate) const CONTROL_RPC_QUEUE_TIMEOUT: Duration = Duration::from_secs(2);

/// Response produced by the control endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_type: Option<&'static str>,
    pub allow: Option<&'static str>,
}

impl HttpResponse {
    fn status(code: u16) -> Self {
        Self {
            status: code,
            body: Vec::new(),
            content_type: None,
            allow: None,
        }
    }

    fn text(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            body: body.into().into_bytes(),
            content_type: Some("text/plain; charset=utf-8"),
            allow: None,
        }
    }

    fn method_not_allowed() -> Self {
        let mut response = Self::status(405);
        response.allow = Some("GET");
        response
    }
}

/// Parsed HTTP request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestTarget {
    pub path: String,
    pub clients: Option<ClientsParam>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    Maintenance { password: Option<String> },
    Status,
    Request { clients: Option<ClientsParam> },
    NotFound,
    MethodNotAllowed,
}

/// Splits a raw request target into path and query.
pub fn parse_target(raw: &str) -> RequestTarget {
    let trimmed = if let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        match rest.find('/') {
            Some(idx) => &rest[idx..],
            None => "/",
        }
    } else {
        raw
    };
    let (path, query) = match trimmed.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (trimmed, None),
    };
    RequestTarget {
        path: path.to_string(),
        clients: query_clients(query),
    }
}

/// Matches a request target against the endpoint's routes.
pub fn route(method: &str, target: &RequestTarget) -> Route {
    let route = match target.path.as_str() {
        "/status" => Route::Status,
        "/request" => Route::Request {
            clients: target.clients,
        },
        "/maintenance" => Route::Maintenance { password: None },
        path => match path.strip_prefix("/maintenance/") {
            Some(password) if !password.is_empty() && !password.contains('/') => Route::Maintenance {
                password: Some(decode_path(password)),
            },
            _ => Route::NotFound,
        },
    };
    if matches!(route, Route::NotFound) {
        return route;
    }
    if method != "GET" {
        return Route::MethodNotAllowed;
    }
    route
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientsParam {
    Value(i64),
    Invalid,
}

fn query_clients(query: Option<&str>) -> Option<ClientsParam> {
    let query = query?;
    let value = url::form_urlencoded::parse(query.as_bytes())
        .find_map(|(key, value)| (key == "clients").then_some(value))?;
    match value.parse::<i64>() {
        Ok(value) if (0..=i32::MAX as i64).contains(&value) => Some(ClientsParam::Value(value)),
        _ => Some(ClientsParam::Invalid),
    }
}

fn decode_path(value: &str) -> String {
    percent_encoding::percent_decode_str(value)
        .decode_utf8_lossy()
        .into_owned()
}

/// Per source-prefix fixed-window limiter for HTTP control requests.
pub struct RequestLimiter {
    counts: IpCounter,
    limit_per_source: u32,
    clock: crate::clock::Clock,
    window_start_secs: u64,
    window_secs: u64,
    local_ips: LocalIps,
}

impl RequestLimiter {
    pub fn new(limit_per_source: u32, window_secs: u64, local_ips: LocalIps) -> Self {
        Self {
            counts: IpCounter::default(),
            limit_per_source,
            clock: crate::clock::Clock::new(),
            window_start_secs: 0,
            window_secs: window_secs.max(1),
            local_ips,
        }
    }

    pub fn allow(&mut self, ip: IpAddr) -> bool {
        let now = self.clock.now_secs();
        self.allow_at(ip, now)
    }

    pub fn allow_at(&mut self, ip: IpAddr, now_secs: u64) -> bool {
        if self.local_ips.is_local(ip) {
            return true;
        }
        let ip = crate::protocol::accounting_key(ip);
        if now_secs.saturating_sub(self.window_start_secs) >= self.window_secs {
            self.counts.clear();
            self.window_start_secs = now_secs;
        }
        if self.counts.len() >= MAX_REQUESTS_GLOBAL {
            return false;
        }
        if self.counts.get(ip) >= self.limit_per_source {
            return false;
        }
        self.counts.increment(ip);
        true
    }
}

/// Everything the HTTP endpoints need from the V2 server.
pub struct ControlContext {
    pub settings: Settings,
    pub maintenance: MaintenanceFlag,
    pub datapath: DatapathHandle,
    pub limiter: RequestLimiter,
}

enum PendingControl {
    Ready(HttpResponse),
    Status {
        datapath: DatapathHandle,
        max_clients: usize,
    },
    Reserve {
        datapath: DatapathHandle,
        requested: i64,
        requester: IpAddr,
    },
}

impl ControlContext {
    /// Limiter window follows `--master-announce-interval`.
    pub fn new(
        settings: Settings,
        maintenance: MaintenanceFlag,
        datapath: DatapathHandle,
        local_ips: LocalIps,
    ) -> Self {
        let limit = settings.ip_limit as u32;
        let window = settings.master_announce_interval.max(1) as u64;
        Self {
            settings,
            maintenance,
            datapath,
            limiter: RequestLimiter::new(limit, window, local_ips),
        }
    }

    #[cfg(test)]
    pub fn handle(&mut self, method: &str, raw_target: &str, peer: IpAddr) -> HttpResponse {
        let pending = self.prepare(method, raw_target, peer);
        execute_control(pending)
    }

    fn prepare(&mut self, method: &str, raw_target: &str, peer: IpAddr) -> PendingControl {
        let target = parse_target(raw_target);
        match route(method, &target) {
            Route::NotFound => PendingControl::Ready(HttpResponse::status(404)),
            Route::MethodNotAllowed => PendingControl::Ready(HttpResponse::method_not_allowed()),
            Route::Maintenance { password } => {
                PendingControl::Ready(self.maintenance_endpoint(password.as_deref(), peer))
            }
            Route::Status => self.prepare_status(peer),
            Route::Request { clients } => self.prepare_request(clients, peer),
        }
    }

    fn maintenance_endpoint(&mut self, password: Option<&str>, peer: IpAddr) -> HttpResponse {
        if !self.limiter.allow(peer) {
            return HttpResponse::status(429);
        }
        let configured = &self.settings.maintenance_password;
        let valid = !configured.is_empty()
            && password.is_some_and(|password| {
                crate::engine::v3::constant_time_eq(password.as_bytes(), configured.as_bytes())
            });
        if valid {
            self.maintenance.store(true);
            tracing::warn!(target: "cncnet_server::server", "Maintenance mode enabled by {peer}.");
            return HttpResponse::status(200);
        }
        tracing::warn!(target: "cncnet_server::server", "Invalid Maintenance mode request by {peer}.");
        HttpResponse::status(401)
    }

    fn prepare_status(&mut self, peer: IpAddr) -> PendingControl {
        if !self.limiter.allow(peer) {
            return PendingControl::Ready(HttpResponse::status(429));
        }
        PendingControl::Status {
            datapath: self.datapath.clone(),
            max_clients: self.settings.max_clients,
        }
    }

    fn prepare_request(&mut self, clients: Option<ClientsParam>, peer: IpAddr) -> PendingControl {
        if !self.limiter.allow(peer) {
            return PendingControl::Ready(HttpResponse::status(429));
        }
        let requested = match clients {
            Some(ClientsParam::Invalid) => return PendingControl::Ready(HttpResponse::status(400)),
            Some(ClientsParam::Value(value)) => value,
            None => {
                if self.maintenance.load() {
                    return PendingControl::Ready(HttpResponse::status(503));
                }
                return PendingControl::Ready(HttpResponse::status(400));
            }
        };
        if self.maintenance.load() {
            return PendingControl::Ready(HttpResponse::status(503));
        }
        PendingControl::Reserve {
            datapath: self.datapath.clone(),
            requested,
            requester: peer,
        }
    }
}

fn execute_control(pending: PendingControl) -> HttpResponse {
    match pending {
        PendingControl::Ready(response) => response,
        PendingControl::Status {
            datapath,
            max_clients,
        } => {
            let Some(mapping_count) = datapath.control_count() else {
                return HttpResponse::status(503);
            };
            let free = max_clients.saturating_sub(mapping_count);
            HttpResponse::text(format!("{free} slots free.\n{mapping_count} slots in use.\n"))
        }
        PendingControl::Reserve {
            datapath,
            requested,
            requester,
        } => match datapath.reserve_lobby(requested, requester) {
            Reservation::Granted(ids) => {
                tracing::info!(target: "cncnet_server::server", "New V2 lobby from host {requester} with {requested} clients.");
                let body = format!(
                    "[{}]",
                    ids.iter().map(|id| id.to_string()).collect::<Vec<_>>().join(",")
                );
                HttpResponse::text(body)
            }
            Reservation::InvalidCount => HttpResponse::status(400),
            Reservation::Maintenance | Reservation::InsufficientCapacity | Reservation::Unavailable => {
                HttpResponse::status(503)
            }
            Reservation::RequesterLimit => HttpResponse::status(429),
        },
    }
}

/// Converts a control response into a hyper reply.
fn build_reply(response: HttpResponse) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    if let Some(content_type) = response.content_type {
        builder = builder.header(hyper::header::CONTENT_TYPE, content_type);
    }
    if let Some(allow) = response.allow {
        builder = builder.header(hyper::header::ALLOW, allow);
    }
    builder
        .body(Full::new(Bytes::from(response.body)))
        .expect("static headers and status code are valid")
}

fn peer_ip(addr: SocketAddr) -> IpAddr {
    crate::protocol::normalize_ip(addr.ip())
}

/// Bound HTTP control server running on its own thread.
pub struct HttpServer {
    pub dual_stack: bool,
    stop: crate::transport::StopFlag,
    thread: std::thread::JoinHandle<()>,
}

impl HttpServer {
    pub fn stop_and_join(self) {
        self.stop.stop();
        let _ = self.thread.join();
    }

    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }
}

/// Binds a dual-stack TCP listener on `port`, falling back to IPv4-only when
/// IPv6 is unavailable, and serves V2 control routes.
pub fn start(context: ControlContext) -> io::Result<HttpServer> {
    bind_and_serve(context, None, false)
}

/// Opens the control-plane listener. `force_ipv4` exists so tests can exercise
/// the degraded IPv4-only path on hosts that do have IPv6.
fn open_listener(port: u16, force_ipv4: bool) -> io::Result<(Socket, bool)> {
    if force_ipv4 {
        return bind_tcp_ipv4_only(port).map(|socket| (socket, false));
    }
    match bind_tcp_dual_stack(port) {
        Ok(socket) => Ok((socket, true)),
        Err(err) if crate::transport::should_fallback_to_ipv4(&err) => {
            tracing::warn!(
                target: "cncnet_server::runtime",
                error = %err,
                "IPv6 dual-stack TCP bind failed; falling back to IPv4-only"
            );
            let socket = bind_tcp_ipv4_only(port).map_err(|v4_err| {
                tracing::warn!(
                    target: "cncnet_server::runtime",
                    error = %v4_err,
                    "IPv4-only TCP bind failed after IPv6 fallback"
                );
                v4_err
            })?;
            Ok((socket, false))
        }
        Err(err) => Err(err),
    }
}

/// Binds the V2 HTTP listener and serves control routes.
fn bind_and_serve(
    mut context: ControlContext,
    port_override: Option<u16>,
    force_ipv4: bool,
) -> io::Result<HttpServer> {
    let port = port_override.unwrap_or(context.settings.tunnel_v2_port);
    let (socket, dual_stack) = open_listener(port, force_ipv4)?;
    let family = if dual_stack { "dual-stack" } else { "IPv4-only" };
    let std_listener: std::net::TcpListener = socket.into();
    let bound_port = std_listener.local_addr().map(|addr| addr.port()).unwrap_or(port);
    context.settings.tunnel_v2_port = bound_port;
    let stop = crate::transport::StopFlag::new();
    let thread_stop = stop.clone();
    let thread = std::thread::Builder::new()
        .name("cncnet-v2-http".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    tracing::error!(target: "cncnet_server::runtime", error = %err, "failed to start HTTP runtime");
                    return;
                }
            };
            runtime.block_on(serve(std_listener, context, thread_stop));
        })?;
    tracing::info!(
        target: "cncnet_server::server",
        "V2 Tunnel http server started on port {bound_port} ({family})."
    );
    Ok(HttpServer {
        dual_stack,
        stop,
        thread,
    })
}

fn bind_tcp_dual_stack(port: u16) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_only_v6(false)?;
    configure_tcp_socket(&socket)?;
    let bind_addr: SocketAddr = (std::net::Ipv6Addr::UNSPECIFIED, port).into();
    socket.bind(&bind_addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Binds an IPv4-only TCP listener.
pub(crate) fn bind_tcp_ipv4_only(port: u16) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(socket2::Protocol::TCP))?;
    configure_tcp_socket(&socket)?;
    let bind_addr: SocketAddr = (std::net::Ipv4Addr::UNSPECIFIED, port).into();
    socket.bind(&bind_addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

fn configure_tcp_socket(socket: &Socket) -> io::Result<()> {
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let on: i32 = 1;
        let rc = unsafe {
            windows_sys::Win32::Networking::WinSock::setsockopt(
                socket.as_raw_socket() as usize,
                windows_sys::Win32::Networking::WinSock::SOL_SOCKET,
                windows_sys::Win32::Networking::WinSock::SO_EXCLUSIVEADDRUSE,
                (&on as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Runs the accept loop until `stop` is flagged, then asks in-flight
/// connections to shut down gracefully and waits for them.
async fn serve(
    std_listener: std::net::TcpListener,
    context: ControlContext,
    stop: crate::transport::StopFlag,
) {
    let listener = match tokio::net::TcpListener::from_std(std_listener) {
        Ok(listener) => listener,
        Err(err) => {
            tracing::error!(target: "cncnet_server::runtime", error = %err, "failed to register HTTP listener");
            return;
        }
    };
    let context = std::sync::Arc::new(std::sync::Mutex::new(context));
    let rpc_limit = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONTROL_RPCS));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    loop {
        if stop.is_stopped() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let context = context.clone();
                        let rpc_limit = rpc_limit.clone();
                        let shutdown = shutdown_rx.clone();
                        connections.spawn(async move {
                            serve_connection(stream, peer, context, rpc_limit, shutdown).await;
                        });
                    }
                    Err(err) => {
                        tracing::warn!(target: "cncnet_server::runtime", error = %err, "HTTP accept error");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
        while connections.try_join_next().is_some() {}
    }
    let _ = shutdown_tx.send(true);
    let drained = tokio::time::timeout(Duration::from_secs(3), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
}

/// Serves HTTP/1 requests on one accepted connection.
async fn serve_connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    context: std::sync::Arc<std::sync::Mutex<ControlContext>>,
    rpc_limit: std::sync::Arc<tokio::sync::Semaphore>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let peer_ip = peer_ip(peer);
    let service = service_fn(move |request: Request<Incoming>| {
        let context = context.clone();
        let rpc_limit = rpc_limit.clone();
        async move { Ok::<_, Infallible>(handle_request(request, peer_ip, context, rpc_limit).await) }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10));
    let connection = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    if *shutdown.borrow() {
        connection.as_mut().graceful_shutdown();
    }
    let result = tokio::select! {
        result = connection.as_mut() => result,
        changed = shutdown.changed() => {
            if changed.is_ok() {
                connection.as_mut().graceful_shutdown();
            }
            connection.as_mut().await
        }
    };
    if let Err(err) = result {
        tracing::debug!(target: "cncnet_server::runtime", error = %err, "HTTP connection ended");
    }
}

/// Handles one hyper request through the shared control context.
async fn handle_request(
    request: Request<Incoming>,
    peer_ip: IpAddr,
    context: std::sync::Arc<std::sync::Mutex<ControlContext>>,
    rpc_limit: std::sync::Arc<tokio::sync::Semaphore>,
) -> Response<Full<Bytes>> {
    let method = request.method().as_str().to_string();
    let target = request.uri().to_string();
    let pending = {
        let mut guard = context.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.prepare(&method, &target, peer_ip)
    };
    let response = match pending {
        PendingControl::Ready(response) => response,
        action => {
            let Ok(Ok(_permit)) =
                tokio::time::timeout(CONTROL_RPC_QUEUE_TIMEOUT, rpc_limit.acquire_owned()).await
            else {
                return build_reply(HttpResponse::status(503));
            };
            match tokio::task::spawn_blocking(move || execute_control(action)).await {
                Ok(response) => response,
                Err(err) => {
                    tracing::error!(target: "cncnet_server::runtime", error = %err, "HTTP control task failed");
                    HttpResponse::status(503)
                }
            }
        }
    };
    build_reply(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn control_with_v2_engine(
        settings: Settings,
    ) -> (ControlContext, std::sync::mpsc::Sender<crate::server::Control>) {
        let clock = crate::clock::Clock::new();
        let engine = crate::engine::v2::V2Engine::new_isolated(
            &settings,
            crate::engine::MaintenanceFlag::new(),
            clock,
        );
        let (control_tx, control_rx) = std::sync::mpsc::channel::<crate::server::Control>();
        std::thread::spawn(move || {
            let mut engine = engine;
            while let Ok(control) = control_rx.recv() {
                crate::server::HandlesControl::handle_control(&mut engine, control, 0);
            }
        });
        let context = ControlContext {
            settings: settings.clone(),
            maintenance: crate::engine::MaintenanceFlag::new(),
            datapath: crate::server::DatapathHandle::from_sender(control_tx.clone()),
            limiter: RequestLimiter::new(settings.ip_limit as u32, 60, LocalIps::default()),
        };
        (context, control_tx)
    }

    fn free_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral tcp");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        port
    }

    fn raw_request(port: u16, request: &str) -> String {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect HTTP server");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("set read timeout");
        stream.write_all(request.as_bytes()).expect("write request");
        let mut response = String::new();
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => response.push_str(&String::from_utf8_lossy(&buf[..n])),
                Err(_) => break,
            }
        }
        response
    }

    #[test]
    fn hyper_server_serves_control_routes_and_shuts_down() {
        let port = free_tcp_port();
        let settings = Settings {
            name: "http-integration".to_string(),
            tunnel_v3_port: 0,
            tunnel_v2_port: port,
            tunnel_v3_enabled: false,
            master_announce: false,
            peer_to_peer: false,
            announce_ipv4: false,
            announce_ipv6: false,
            ..Settings::default()
        };
        let shutdown = crate::host::Shutdown::new();
        let server_shutdown = shutdown.clone();
        let handle = std::thread::spawn(move || crate::server::run(settings, Some(server_shutdown)));
        let mut ready = false;
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ready, "HTTP server did not start listening");

        let status = raw_request(
            port,
            "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(
            status.starts_with("HTTP/1.1 200"),
            "unexpected status response: {status}"
        );
        let status_lower = status.to_ascii_lowercase();
        assert!(status_lower.contains("content-type: text/plain; charset=utf-8"));
        assert!(
            status_lower.contains("slots free."),
            "missing slot counts: {status}"
        );
        assert!(
            status_lower.contains("slots in use."),
            "missing slot counts: {status}"
        );

        let request = raw_request(
            port,
            "GET /request?clients=2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(
            request.starts_with("HTTP/1.1 200"),
            "unexpected request response: {request}"
        );
        let body = request.split("\r\n\r\n").nth(1).unwrap_or("");
        assert!(
            body.starts_with('[') && body.ends_with(']'),
            "unexpected lobby body: {body}"
        );

        let not_allowed = raw_request(
            port,
            "POST /status HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert!(
            not_allowed.starts_with("HTTP/1.1 405"),
            "unexpected 405 response: {not_allowed}"
        );
        assert!(
            not_allowed.to_ascii_lowercase().contains("allow: get"),
            "missing Allow header: {not_allowed}"
        );

        let missing = raw_request(
            port,
            "GET /missing HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(
            missing.starts_with("HTTP/1.1 404"),
            "unexpected 404 response: {missing}"
        );

        shutdown.request();
        let result = handle.join().expect("server thread must not panic");
        assert!(
            result.is_ok(),
            "server returned error on clean shutdown: {result:?}"
        );
    }

    #[test]
    fn stalled_datapath_returns_503_without_blocking_maintenance() {
        let port = free_tcp_port();
        let settings = Settings {
            name: "stalled-http".to_string(),
            tunnel_v2_port: port,
            maintenance_password: "pw".to_string(),
            master_announce: false,
            peer_to_peer: false,
            announce_ipv4: false,
            announce_ipv6: false,
            ..Settings::default()
        };
        let (control_tx, control_rx) = std::sync::mpsc::channel::<crate::server::Control>();
        let context = ControlContext {
            settings,
            maintenance: crate::engine::MaintenanceFlag::new(),
            datapath: crate::server::DatapathHandle::from_sender(control_tx),
            limiter: RequestLimiter::new(8, 60, LocalIps::default()),
        };
        let server = start(context).expect("start HTTP server");
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut ready = false;
        while std::time::Instant::now() < deadline {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready, "HTTP server did not start listening");

        let status_thread = std::thread::spawn(move || {
            raw_request(
                port,
                "GET /status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
        });
        let pending_control = control_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("status request should reach the control RPC");
        assert!(matches!(pending_control, crate::server::Control::Count { .. }));
        let started = std::time::Instant::now();
        let maintenance = raw_request(
            port,
            "GET /maintenance/pw HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let maintenance_elapsed = started.elapsed();
        let status = status_thread.join().expect("status request thread");
        drop(pending_control);
        server.stop_and_join();

        assert!(
            maintenance.starts_with("HTTP/1.1 200"),
            "maintenance failed: {maintenance}"
        );
        assert!(
            status.starts_with("HTTP/1.1 503"),
            "status should report unavailable: {status}"
        );
        assert!(
            maintenance_elapsed < Duration::from_secs(1),
            "maintenance was blocked by stalled status RPC for {maintenance_elapsed:?}"
        );
    }

    #[test]
    fn ipv4_only_listener_binds_ipv4_wildcard() {
        let socket = bind_tcp_ipv4_only(0).expect("bind ipv4 tcp");
        let addr = socket
            .local_addr()
            .ok()
            .and_then(|a| a.as_socket())
            .expect("addr");
        assert!(addr.is_ipv4(), "expected IPv4 listener, got {addr}");
        assert_ne!(addr.port(), 0);
        // IPv4 loopback must be reachable through the bound listener.
        std::net::TcpStream::connect(("127.0.0.1", addr.port())).expect("connect IPv4 listener");
    }

    #[test]
    fn bind_and_serve_forced_ipv4_marks_server_ipv4_only() {
        let settings = Settings {
            name: "http-ipv4-forced".to_string(),
            tunnel_v2_port: 0,
            master_announce: false,
            peer_to_peer: false,
            announce_ipv4: false,
            announce_ipv6: false,
            ..Settings::default()
        };
        let (control_tx, _control_rx) = std::sync::mpsc::channel();
        let context = ControlContext {
            settings,
            maintenance: crate::engine::MaintenanceFlag::new(),
            datapath: crate::server::DatapathHandle::from_sender(control_tx),
            limiter: RequestLimiter::new(8, 60, LocalIps::default()),
        };
        let server = match bind_and_serve(context, Some(0), true) {
            Ok(server) => server,
            Err(err) => panic!("forced IPv4-only HTTP bind failed: {err}"),
        };
        assert!(!server.dual_stack);
        server.stop_and_join();
    }

    #[test]
    fn open_listener_forced_ipv4_reports_ipv4_only() {
        let (socket, dual_stack) = open_listener(0, true).expect("open listener");
        assert!(!dual_stack);
        let addr = socket
            .local_addr()
            .ok()
            .and_then(|a| a.as_socket())
            .expect("addr");
        assert!(addr.is_ipv4());
    }

    #[test]
    fn routes_match_exact_paths_and_methods() {
        let get = |raw: &str| route("GET", &parse_target(raw));
        assert_eq!(get("/status"), Route::Status);
        assert_eq!(get("/request"), Route::Request { clients: None });
        assert_eq!(
            get("/request?clients=3"),
            Route::Request {
                clients: Some(ClientsParam::Value(3))
            }
        );
        assert_eq!(
            get("/maintenance/secret"),
            Route::Maintenance {
                password: Some("secret".to_string())
            }
        );
        assert_eq!(get("/maintenance"), Route::Maintenance { password: None });
        assert_eq!(get("/STATUS"), Route::NotFound);
        assert_eq!(get("/status/"), Route::NotFound);
        assert_eq!(get("/maintenance/"), Route::NotFound);
        assert_eq!(get("/maintenance/a/b"), Route::NotFound);
        assert_eq!(route("POST", &parse_target("/status")), Route::MethodNotAllowed);
        assert_eq!(get("/missing"), Route::NotFound);
        assert_eq!(
            get("/request?clients=2&clients=3"),
            Route::Request {
                clients: Some(ClientsParam::Value(2))
            }
        );
        assert_eq!(
            get("/request?clients=abc"),
            Route::Request {
                clients: Some(ClientsParam::Invalid)
            }
        );
    }

    #[test]
    fn limiter_enforces_per_ip_limit_within_window_and_resets() {
        let mut limiter = RequestLimiter::new(2, 60, LocalIps::default());
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let other: IpAddr = "203.0.113.6".parse().unwrap();
        let base = limiter.window_start_secs;
        assert!(limiter.allow_at(ip, base));
        assert!(limiter.allow_at(ip, base));
        assert!(!limiter.allow_at(ip, base));
        assert!(limiter.allow_at(other, base));
        assert!(limiter.allow_at(ip, base + 60));
    }

    #[test]
    fn limiter_shares_ipv6_64_and_separates_other_prefixes() {
        let mut limiter = RequestLimiter::new(2, 60, LocalIps::default());
        let base = limiter.window_start_secs;
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let second: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        let other_prefix: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(limiter.allow_at(first, base));
        assert!(limiter.allow_at(second, base));
        assert!(!limiter.allow_at(first, base));
        assert!(!limiter.allow_at(second, base));
        assert!(limiter.allow_at(other_prefix, base));
    }

    #[test]
    fn limiter_exempts_local_and_does_not_consume_remote_slots() {
        let local: IpAddr = "192.0.2.10".parse().unwrap();
        let remote: IpAddr = "203.0.113.5".parse().unwrap();
        let mut limiter = RequestLimiter::new(
            1,
            60,
            LocalIps::from_ips([
                local,
                "127.0.0.1".parse().unwrap(),
                "::1".parse().unwrap(),
                "::ffff:192.0.2.10".parse().unwrap(),
            ]),
        );
        let base = limiter.window_start_secs;
        for _ in 0..10 {
            assert!(limiter.allow_at(local, base));
            assert!(limiter.allow_at("::ffff:192.0.2.10".parse().unwrap(), base));
            assert!(limiter.allow_at("127.0.0.1".parse().unwrap(), base));
            assert!(limiter.allow_at("::1".parse().unwrap(), base));
        }
        assert!(limiter.counts.is_empty());
        assert!(limiter.allow_at(remote, base));
        assert!(!limiter.allow_at(remote, base));
        assert!(limiter.allow_at(local, base));
    }

    #[test]
    fn local_control_requests_are_not_limited_when_ip_limit_is_one() {
        let settings = Settings {
            ip_limit: 1,
            master_announce_interval: 60,
            maintenance_password: "pw".to_string(),
            ..Settings::default()
        };
        let (mut context, _control) = control_with_v2_engine(settings);
        // Rebuild the data-plane engine with loopback marked local as in production.
        let clock = crate::clock::Clock::new();
        let engine = crate::engine::v2::V2Engine::new(
            &context.settings,
            crate::engine::MaintenanceFlag::new(),
            clock,
            LocalIps::from_ips(["127.0.0.1".parse().unwrap()]),
        );
        let (tx, rx) = std::sync::mpsc::channel::<crate::server::Control>();
        std::thread::spawn(move || {
            let mut engine = engine;
            while let Ok(control) = rx.recv() {
                crate::server::HandlesControl::handle_control(&mut engine, control, 0);
            }
        });
        context.datapath = crate::server::DatapathHandle::from_sender(tx);
        context.limiter = RequestLimiter::new(1, 60, LocalIps::from_ips(["127.0.0.1".parse().unwrap()]));
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let remote: IpAddr = "198.51.100.10".parse().unwrap();
        for _ in 0..5 {
            assert_eq!(context.handle("GET", "/request?clients=2", local).status, 200);
            assert_eq!(context.handle("GET", "/status", local).status, 200);
        }
        assert_eq!(context.handle("GET", "/request?clients=2", remote).status, 200);
        assert_eq!(context.handle("GET", "/request?clients=2", remote).status, 429);
        assert_eq!(context.handle("GET", "/status", remote).status, 429);
        assert_eq!(context.handle("GET", "/request?clients=2", local).status, 200);
        assert_eq!(context.handle("GET", "/maintenance/pw", local).status, 200);
        assert!(context.maintenance.load());
        assert_eq!(context.handle("GET", "/request?clients=2", local).status, 503);
        assert_eq!(context.handle("GET", "/status", local).status, 200);
    }

    #[test]
    fn request_checks_per_ip_window_and_held_slot_limit() {
        let settings = Settings {
            ip_limit: 2,
            max_clients: 200,
            master_announce_interval: 60,
            ..Settings::default()
        };
        let (mut context, _control) = control_with_v2_engine(settings);
        let a: IpAddr = "198.51.100.10".parse().unwrap();
        let b: IpAddr = "203.0.113.20".parse().unwrap();
        let fresh_limiter = |context: &mut ControlContext| {
            context.limiter = RequestLimiter::new(8, 60, LocalIps::default());
        };

        // ip_limit=2 permits two request-window admissions from A.
        assert_eq!(context.handle("GET", "/request?clients=2", a).status, 200);
        assert_eq!(context.handle("GET", "/request?clients=2", a).status, 200);
        assert_eq!(context.handle("GET", "/request?clients=2", a).status, 429);
        // Another IP has its own request window and held-slot count.
        assert_eq!(context.handle("GET", "/request?clients=2", b).status, 200);

        // A already holds 4 slots; its requester capacity is one full game
        // (8 slots) when ip_limit is below that, not ip_limit * 8.
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=2", a).status, 200);
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=2", a).status, 200);
        // A new request window does not bypass the held-slot cap.
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=2", a).status, 429);
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=8", a).status, 429);

        // B still has its own held-slot budget.
        // B holds 2 slots; it can add 4 and then 2 more to reach 8.
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=4", b).status, 200);
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=2", b).status, 200);
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=2", b).status, 429);
        fresh_limiter(&mut context);
        assert_eq!(context.handle("GET", "/request?clients=8", b).status, 429);
    }
}
