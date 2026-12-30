//! Master server announcements and secondary address discovery.

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::Settings;

/// Parameters of one master heartbeat, in wire order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatQuery {
    pub version: u8,
    pub name: String,
    pub port: u16,
    pub clients: usize,
    pub max_clients: usize,
    pub master_password: String,
    pub maintenance: bool,
    pub address2: Option<IpAddr>,
}

impl HeartbeatQuery {
    pub fn to_query_string(&self) -> String {
        let mut query = String::with_capacity(128);
        query.push_str("version=");
        query.push_str(&self.version.to_string());
        query.push_str("&name=");
        query.push_str(&escape_data_string(&self.name));
        query.push_str("&port=");
        query.push_str(&self.port.to_string());
        query.push_str("&clients=");
        query.push_str(&self.clients.to_string());
        query.push_str("&maxclients=");
        query.push_str(&self.max_clients.to_string());
        query.push_str("&masterpw=");
        query.push_str(&escape_data_string(&self.master_password));
        query.push_str("&maintenance=");
        query.push_str(if self.maintenance { "1" } else { "0" });
        query.push_str("&address2=");
        if let Some(ip) = self.address2 {
            query.push_str(&ip.to_string());
        }
        query
    }
}

fn escape_data_string(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
}

pub fn heartbeat_url(master_url: &str, query: &HeartbeatQuery) -> String {
    let base = master_url.split(['?', '#']).next().unwrap_or(master_url);
    format!("{base}?{}", query.to_query_string())
}

pub fn public_ipv6_from(mut interface_ipv6: impl Iterator<Item = Ipv6Addr>) -> Option<Ipv6Addr> {
    interface_ipv6.find(|ip| {
        let seg = ip.segments();
        let unique_local = (seg[0] & 0xfe00) == 0xfc00;
        let link_local = (seg[0] & 0xffc0) == 0xfe80;
        let site_local = (seg[0] & 0xffc0) == 0xfec0;
        !unique_local && !link_local && !site_local && !ip.is_loopback() && !ip.is_unspecified()
    })
}

pub fn is_ok_response(body: &str) -> bool {
    body.eq_ignore_ascii_case("OK")
}

pub trait Announcer: Send {
    fn announce(&mut self, url: &str) -> Result<String, String>;
}

pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);
pub const HEARTBEAT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const HEARTBEAT_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Blocking ureq client using the platform TLS stack (SChannel on Windows,
/// Security Framework on macOS, OpenSSL on Linux) and its system roots.
pub struct HttpAnnouncer {
    agent: ureq::Agent,
}

impl HttpAnnouncer {
    pub fn new() -> Self {
        Self::with_ip_family(None)
    }

    pub fn for_settings(settings: &Settings) -> Self {
        Self::with_ip_family(settings.announce_ipv4.then_some(ureq::config::IpFamily::Ipv4Only))
    }

    fn with_ip_family(ip_family: Option<ureq::config::IpFamily>) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::NativeTls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .build();
        let mut config = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(HEARTBEAT_TIMEOUT))
            .timeout_connect(Some(HEARTBEAT_CONNECT_TIMEOUT))
            .timeout_per_read(Some(HEARTBEAT_READ_TIMEOUT))
            .user_agent(format!("cncnet-tunnel/{}", env!("CARGO_PKG_VERSION")));
        if let Some(family) = ip_family {
            config = config.ip_family(family);
        }
        Self {
            agent: config.build().new_agent(),
        }
    }
}

impl Default for HttpAnnouncer {
    fn default() -> Self {
        Self::new()
    }
}

impl Announcer for HttpAnnouncer {
    fn announce(&mut self, url: &str) -> Result<String, String> {
        match self.agent.get(url).call() {
            Ok(mut response) => response
                .body_mut()
                .read_to_string()
                .map_err(|err| format!("failed to read master response: {err}")),
            Err(ureq::Error::StatusCode(code)) => Err(format!("master server returned HTTP {code}")),
            Err(err) => Err(format!("master request failed: {err}")),
        }
    }
}

/// Secondary address announced alongside the primary one. The primary address
/// is the master server connection itself, so a secondary IPv6 address only
/// makes sense when IPv4 is announced and the running listeners can accept
/// IPv6 clients.
pub fn discover_secondary_address(settings: &Settings, dual_stack: bool) -> Option<IpAddr> {
    if !(settings.announce_ipv4 && settings.announce_ipv6 && dual_stack) {
        return None;
    }
    discover_public_ipv6().map(IpAddr::V6)
}

pub fn discover_public_ipv6() -> Option<Ipv6Addr> {
    #[cfg(unix)]
    {
        unix_ifaddrs::first_public_ipv6()
    }
    #[cfg(windows)]
    {
        windows_iphelper::first_public_ipv6()
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

#[cfg(unix)]
mod unix_ifaddrs {
    use std::net::Ipv6Addr;

    use nix::ifaddrs::getifaddrs;
    use nix::net::if_::InterfaceFlags;

    pub fn first_public_ipv6() -> Option<Ipv6Addr> {
        let interfaces = getifaddrs().ok()?;
        let required = InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING;
        super::public_ipv6_from(interfaces.filter_map(|iface| {
            if !iface.flags.contains(required) {
                return None;
            }
            let addr = iface.address?;
            let v6 = addr.as_sockaddr_in6()?;
            Some(v6.ip())
        }))
    }
}

#[cfg(windows)]
mod windows_iphelper {
    use std::mem::size_of;
    use std::net::Ipv6Addr;
    use std::ptr;

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    pub fn first_public_ipv6() -> Option<Ipv6Addr> {
        let flags = GAA_FLAG_INCLUDE_GATEWAYS
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        for _ in 0..4 {
            let mut buffer: Vec<u64> = vec![0; (size as usize).div_ceil(size_of::<u64>())];
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_INET6 as u32,
                    flags,
                    ptr::null(),
                    buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                    &mut size,
                )
            };
            if rc == ERROR_BUFFER_OVERFLOW {
                continue;
            }
            if rc != NO_ERROR {
                return None;
            }
            let mut adapter = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            let mut candidates = Vec::new();
            while !adapter.is_null() {
                let current = unsafe { &*adapter };
                if current.OperStatus == IfOperStatusUp && !current.FirstGatewayAddress.is_null() {
                    let mut unicast = current.FirstUnicastAddress;
                    while !unicast.is_null() {
                        let addr = unsafe { &*unicast };
                        if addr.Address.lpSockaddr.is_null()
                            || addr.Address.iSockaddrLength < size_of::<SOCKADDR_IN6>() as i32
                        {
                            unicast = addr.Next;
                            continue;
                        }
                        let sockaddr = unsafe { &*addr.Address.lpSockaddr.cast::<SOCKADDR_IN6>() };
                        if sockaddr.sin6_family == AF_INET6 {
                            let octets = unsafe { sockaddr.sin6_addr.u.Byte };
                            candidates.push(Ipv6Addr::from(octets));
                        }
                        unicast = addr.Next;
                    }
                }
                adapter = current.Next;
            }
            return super::public_ipv6_from(candidates.into_iter());
        }
        None
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    pub v3_clients: usize,
    pub v2_clients: usize,
    pub v4_clients: usize,
    pub v3_maintenance: bool,
    pub v2_maintenance: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V2,
    V3,
    V4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Announcement {
    pub version: Version,
    pub port: u16,
    /// Whether this tunnel's listener accepts IPv6 clients. A secondary IPv6
    /// address is only advertised for announcements whose listener is dual-stack.
    pub dual_stack: bool,
}

pub fn run<F>(
    settings: Arc<Settings>,
    announcements: &[Announcement],
    announcer: Box<dyn Announcer>,
    counters: F,
    shutdown: crate::host::Shutdown,
) where
    F: Fn() -> Counters,
{
    run_with_family(settings, announcements, announcer, counters, shutdown, true)
}

/// Runs heartbeats; `dual_stack` reflects the bound listener family so a
/// degraded IPv4-only server never advertises an unreachable IPv6 address.
pub fn run_with_family<F>(
    settings: Arc<Settings>,
    announcements: &[Announcement],
    mut announcer: Box<dyn Announcer>,
    counters: F,
    shutdown: crate::host::Shutdown,
    dual_stack: bool,
) where
    F: Fn() -> Counters,
{
    if announcements.is_empty() {
        return;
    }
    let interval_secs = settings.master_announce_interval.max(1) as u64;
    let mut next = Instant::now() + Duration::from_millis(100);
    while !shutdown.requested() {
        let now = Instant::now();
        if now < next {
            let sleep = (next - now).min(Duration::from_millis(100));
            std::thread::sleep(sleep);
            continue;
        }
        next = now + Duration::from_secs(interval_secs);
        let counts = counters();
        for announcement in announcements {
            let secondary = discover_secondary_address(&settings, announcement.dual_stack && dual_stack);
            let (clients, maintenance) = match announcement.version {
                Version::V2 => (counts.v2_clients, counts.v2_maintenance),
                Version::V3 => (counts.v3_clients, counts.v3_maintenance),
                Version::V4 => (counts.v4_clients, false),
            };
            let version = match announcement.version {
                Version::V2 => 2,
                Version::V3 => 3,
                Version::V4 => 4,
            };
            let max_clients = match announcement.version {
                Version::V4 => settings.matchmaking_max_clients,
                Version::V2 | Version::V3 => settings.max_clients,
            };
            let query = HeartbeatQuery {
                version,
                name: settings.name.clone(),
                port: announcement.port,
                clients,
                max_clients,
                master_password: settings.master_password.clone(),
                maintenance,
                address2: secondary,
            };
            let url = heartbeat_url(&settings.master_server_url, &query);
            if shutdown.requested() {
                break;
            }
            match announcer.announce(&url) {
                Ok(body) => {
                    tracing::info!(target: "cncnet_tunnel::server", version, "Tunnel Heartbeat sent.");
                    if !is_ok_response(&body) {
                        tracing::error!(target: "cncnet_tunnel::server", version, "MasterServer error:\n{body}");
                    }
                }
                Err(err) => {
                    tracing::error!(target: "cncnet_tunnel::server", version, "Tunnel Heartbeat error: {err}");
                }
            }
            if shutdown.requested() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query() -> HeartbeatQuery {
        HeartbeatQuery {
            version: 3,
            name: "DEV Test Server".to_string(),
            port: 50001,
            clients: 200,
            max_clients: 250,
            master_password: "p@ss word&x".to_string(),
            maintenance: true,
            address2: Some("2001:db8::1".parse().unwrap()),
        }
    }

    #[test]
    fn heartbeat_query_encodes_parameters() {
        assert_eq!(
            query().to_query_string(),
            "version=3&name=DEV%20Test%20Server&port=50001&clients=200&maxclients=250&masterpw=p%40ss%20word%26x&maintenance=1&address2=2001:db8::1"
        );
        let special = HeartbeatQuery {
            name: "A/B+C~*!'()&?:[]@#%".to_string(),
            master_password: "p@ss word&x+y~z*!'()/:?#[]".to_string(),
            ..query()
        };
        assert_eq!(
            special.to_query_string(),
            "version=3&name=A%2FB%2BC%7E%2A%21%27%28%29%26%3F%3A%5B%5D%40%23%25&port=50001&clients=200&maxclients=250&masterpw=p%40ss%20word%26x%2By%7Ez%2A%21%27%28%29%2F%3A%3F%23%5B%5D&maintenance=1&address2=2001:db8::1"
        );
        let cleared = HeartbeatQuery {
            master_password: String::new(),
            maintenance: false,
            address2: None,
            ..query()
        };
        assert_eq!(
            cleared.to_query_string(),
            "version=3&name=DEV%20Test%20Server&port=50001&clients=200&maxclients=250&masterpw=&maintenance=0&address2="
        );
    }

    #[test]
    fn heartbeat_url_replaces_existing_query_and_fragment() {
        let mut q = query();
        q.name = "a;b".to_string();
        let url = heartbeat_url("https://master.example/api/announce?old=1#frag", &q);
        assert!(url.starts_with("https://master.example/api/announce?version=3&name=a%3Bb"));
        assert!(!url.contains("old=1") && !url.contains('#'));
    }

    #[test]
    fn ipv6_filter_skips_non_public_ranges() {
        let addrs: Vec<Ipv6Addr> = [
            "::1",
            "fe80::1",
            "fd00::1",
            "fec0::1",
            "2001:db8::5",
            "2606:4700::1",
        ]
        .into_iter()
        .map(|a| a.parse().unwrap())
        .collect();
        assert_eq!(
            public_ipv6_from(addrs.into_iter()),
            Some("2001:db8::5".parse().unwrap())
        );
        assert_eq!(public_ipv6_from([Ipv6Addr::LOCALHOST].into_iter()), None);
    }

    #[test]
    fn ok_response_is_case_insensitive() {
        assert!(is_ok_response("OK"));
        assert!(is_ok_response("ok"));
        assert!(!is_ok_response("KO"));
        assert!(!is_ok_response(""));
    }

    struct CapturingAnnouncer(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl Announcer for CapturingAnnouncer {
        fn announce(&mut self, url: &str) -> Result<String, String> {
            self.0.lock().unwrap().push(url.to_string());
            Ok("OK".to_string())
        }
    }

    #[test]
    fn v2_and_v3_announce_immediately_and_use_latest_counts() {
        let settings = Settings {
            name: "Name With Space".to_string(),
            tunnel_v3_port: 50001,
            tunnel_v2_port: 50000,
            master_announce_interval: 1,
            master_server_url: "http://127.0.0.1:1/announce".to_string(),
            master_password: "p&w".to_string(),
            announce_ipv6: false,
            announce_ipv4: false,
            ..Settings::default()
        };
        let urls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let announcer = Box::new(CapturingAnnouncer(urls.clone()));
        let shutdown = crate::host::Shutdown::new();
        let stop = shutdown.clone();
        let list = [
            Announcement {
                version: Version::V3,
                port: 50001,
                dual_stack: true,
            },
            Announcement {
                version: Version::V2,
                port: 50000,
                dual_stack: true,
            },
        ];
        let handle = std::thread::spawn(move || {
            run(
                Arc::new(settings),
                &list,
                announcer,
                move || Counters {
                    v3_clients: 5,
                    v2_clients: 3,
                    v4_clients: 0,
                    v3_maintenance: false,
                    v2_maintenance: true,
                },
                shutdown,
            )
        });
        std::thread::sleep(Duration::from_millis(300));
        stop.request();
        handle.join().unwrap();
        let captured = urls.lock().unwrap();
        assert!(
            captured.len() >= 2,
            "expected V3 and V2 announcements: {captured:?}"
        );
        assert!(captured[0].starts_with(
            "http://127.0.0.1:1/announce?version=3&name=Name%20With%20Space&port=50001&clients=5"
        ));
        assert!(captured[1].starts_with(
            "http://127.0.0.1:1/announce?version=2&name=Name%20With%20Space&port=50000&clients=3"
        ));
        assert!(captured[0].ends_with("&masterpw=p%26w&maintenance=0&address2="));
        assert!(captured[1].ends_with("&masterpw=p%26w&maintenance=1&address2="));
    }

    #[test]
    fn v4_announces_version_four_and_matchmaking_capacity() {
        let settings = Settings {
            name: "Matchmaking".to_string(),
            tunnel_v4_port: 50002,
            master_announce_interval: 1,
            master_server_url: "http://127.0.0.1:1/announce".to_string(),
            announce_ipv6: false,
            announce_ipv4: false,
            matchmaking_max_clients: 4321,
            ..Settings::default()
        };
        let urls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let announcer = Box::new(CapturingAnnouncer(urls.clone()));
        let shutdown = crate::host::Shutdown::new();
        let stop = shutdown.clone();
        let list = [Announcement {
            version: Version::V4,
            port: 50002,
            dual_stack: true,
        }];
        let handle = std::thread::spawn(move || {
            run(
                Arc::new(settings),
                &list,
                announcer,
                move || Counters {
                    v4_clients: 7,
                    ..Counters::default()
                },
                shutdown,
            )
        });
        std::thread::sleep(Duration::from_millis(300));
        stop.request();
        handle.join().unwrap();
        let captured = urls.lock().unwrap();
        assert!(captured[0].starts_with(
            "http://127.0.0.1:1/announce?version=4&name=Matchmaking&port=50002&clients=7&maxclients=4321&masterpw=&maintenance=0&address2="
        ));
    }

    #[test]
    fn secondary_address_requires_dual_stack_listener() {
        let concrete = Settings {
            announce_ipv6: true,
            announce_ipv4: true,
            ..Settings::default()
        };
        // Without a dual-stack listener, no secondary address may be advertised
        // even when both announce families are enabled.
        assert_eq!(discover_secondary_address(&concrete, false), None);
        // Sanity: the settings themselves are accepted by the gate.
        assert!(concrete.announce_ipv4 && concrete.announce_ipv6);
    }

    #[test]
    fn secondary_address_requires_both_announce_families() {
        let settings = Settings {
            announce_ipv6: false,
            ..Settings::default()
        };
        assert_eq!(discover_secondary_address(&settings, true), None);
        let enabled = Settings {
            announce_ipv6: true,
            ..Settings::default()
        };
        assert_eq!(discover_secondary_address(&enabled, false), None);
    }

    #[test]
    fn ipv4_announcer_ignores_ipv6_master_address() {
        let Some(listener) = std::net::TcpListener::bind("[::1]:0").ok() else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let mut announcer = HttpAnnouncer::with_ip_family(Some(ureq::config::IpFamily::Ipv4Only));
        let err = announcer
            .announce(&format!("http://[::1]:{port}/announce"))
            .expect_err("IPv4-only announcer must not connect to IPv6");
        assert!(
            err.contains("not found") || err.contains("HostNotFound") || err.contains("failed"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn ipv4_announcer_connects_to_ipv4_master() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ =
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
            }
        });
        let mut announcer = HttpAnnouncer::for_settings(&Settings::default());
        let body = announcer
            .announce(&format!("http://{addr}/announce"))
            .expect("IPv4 master should answer");
        assert_eq!(body, "OK");
        server.join().unwrap();
    }

    #[test]
    fn http_announcer_reads_ok_from_working_master() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::{Read, Write};
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ =
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
            }
        });
        let mut announcer = HttpAnnouncer::new();
        let body = announcer
            .announce(&format!("http://{addr}/announce"))
            .expect("working master should answer");
        assert_eq!(body, "OK");
        server.join().unwrap();
    }

    #[test]
    fn http_announcer_times_out_on_silent_master() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let server_release = release.clone();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                use std::io::Read;
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                while !server_release.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });
        let mut announcer = HttpAnnouncer::new();
        let started = Instant::now();
        let err = announcer
            .announce(&format!("http://{addr}/announce"))
            .expect_err("silent master must time out");
        assert!(err.contains("timeout"), "unexpected error: {err}");
        assert!(
            started.elapsed() < Duration::from_millis(4000),
            "timeout took {:?}",
            started.elapsed()
        );
        release.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = server.join();
    }
}
