//! Runtime configuration and validation.

pub const DEFAULT_TUNNEL_V2_PORT: u16 = 50000;
pub const DEFAULT_TUNNEL_V3_PORT: u16 = 50001;
pub const DEFAULT_TUNNEL_V4_PORT: u16 = 50002;
pub const DEFAULT_STUN_PORT: u16 = 3478;
pub const DEFAULT_MAX_CLIENTS: usize = 200;
pub const DEFAULT_IP_LIMIT: usize = 8;
pub const DEFAULT_MAX_PACKET_SIZE: usize = 2048;
pub const DEFAULT_MATCHMAKING_MAX_CLIENTS: usize = 2000;
pub const DEFAULT_MATCHMAKING_CLIENT_TIMEOUT: u64 = 25;
pub const DEFAULT_MATCHMAKING_IP_LIMIT: usize = 32;
pub const DEFAULT_MATCHMAKING_MAX_RELAY_BYTES: usize = 1200;
pub const MATCHMAKING_CLEANUP_INTERVAL_SECS: u64 = 5;
pub const DEFAULT_MAX_PINGS_GLOBAL: u16 = 1024;
pub const DEFAULT_MAX_PINGS_PER_IP: u16 = 20;
pub const DEFAULT_MASTER_ANNOUNCE_INTERVAL: u16 = 60;
pub const DEFAULT_CLIENT_TIMEOUT: u64 = 60;
pub const DEFAULT_LOCAL_IP_EXEMPT: bool = true;
pub const DEFAULT_MASTER_SERVER_URL: &str = "https://cncnet.org/api/v1/master-announce";

/// Fixed wire-protocol bounds.
pub const PING_REQUEST_LEN: usize = 50;
pub const PING_RESPONSE_LEN: usize = 12;
pub const V3_HEADER_LEN: usize = 8;
pub const V3_COMMAND_LEN: usize = 29;
pub const V3_PLAYER_ID_BYTES: usize = 4;
pub const V3_MAINTENANCE_OPCODE: u8 = 0;
pub const V2_HEADER_LEN: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Information = 2,
    Warning = 3,
    Error = 4,
    Critical = 5,
    None = 6,
}

impl LogLevel {
    pub const NAMES: [&'static str; 7] = [
        "Trace",
        "Debug",
        "Information",
        "Warning",
        "Error",
        "Critical",
        "None",
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "trace" => Some(Self::Trace),
            "debug" => Some(Self::Debug),
            "information" | "info" => Some(Self::Information),
            "warning" | "warn" => Some(Self::Warning),
            "error" => Some(Self::Error),
            "critical" | "fatal" => Some(Self::Critical),
            "none" | "off" => Some(Self::None),
            _ => None,
        }
    }

    /// Minimum `tracing` level name that this threshold accepts.
    pub fn as_filter(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Information => "info",
            Self::Warning => "warn",
            Self::Error | Self::Critical => "error",
            Self::None => "off",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Settings {
    pub name: String,
    pub tunnel_v2_enabled: bool,
    pub tunnel_v3_enabled: bool,
    pub tunnel_v4_enabled: bool,
    pub tunnel_v2_port: u16,
    pub tunnel_v3_port: u16,
    pub tunnel_v4_port: u16,
    pub max_clients: usize,
    pub master_announce: bool,
    pub master_password: String,
    pub maintenance_password: String,
    pub master_server_url: String,
    pub ip_limit: usize,
    pub peer_to_peer: bool,
    pub log_level: LogLevel,
    pub announce_ipv4: bool,
    pub announce_ipv6: bool,
    pub max_packet_size: usize,
    pub max_pings_global: u16,
    pub max_pings_per_ip: u16,
    pub master_announce_interval: u16,
    pub client_timeout: u64,
    pub matchmaking_max_clients: usize,
    pub matchmaking_client_timeout: u64,
    pub matchmaking_ip_limit: usize,
    pub matchmaking_max_relay_bytes: usize,
    pub stun_port: u16,
    pub local_ip_exempt: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            name: String::new(),
            tunnel_v2_enabled: true,
            tunnel_v3_enabled: true,
            tunnel_v4_enabled: false,
            tunnel_v2_port: DEFAULT_TUNNEL_V2_PORT,
            tunnel_v3_port: DEFAULT_TUNNEL_V3_PORT,
            tunnel_v4_port: DEFAULT_TUNNEL_V4_PORT,
            max_clients: DEFAULT_MAX_CLIENTS,
            master_announce: true,
            master_password: String::new(),
            maintenance_password: String::new(),
            master_server_url: DEFAULT_MASTER_SERVER_URL.to_string(),
            ip_limit: DEFAULT_IP_LIMIT,
            peer_to_peer: true,
            log_level: LogLevel::Warning,
            announce_ipv4: true,
            announce_ipv6: false,
            max_packet_size: DEFAULT_MAX_PACKET_SIZE,
            max_pings_global: DEFAULT_MAX_PINGS_GLOBAL,
            max_pings_per_ip: DEFAULT_MAX_PINGS_PER_IP,
            master_announce_interval: DEFAULT_MASTER_ANNOUNCE_INTERVAL,
            client_timeout: DEFAULT_CLIENT_TIMEOUT,
            matchmaking_max_clients: DEFAULT_MATCHMAKING_MAX_CLIENTS,
            matchmaking_client_timeout: DEFAULT_MATCHMAKING_CLIENT_TIMEOUT,
            matchmaking_ip_limit: DEFAULT_MATCHMAKING_IP_LIMIT,
            matchmaking_max_relay_bytes: DEFAULT_MATCHMAKING_MAX_RELAY_BYTES,
            stun_port: DEFAULT_STUN_PORT,
            local_ip_exempt: DEFAULT_LOCAL_IP_EXEMPT,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("Option '--name' is required.".to_string());
        }
        if self.name.contains(';') {
            return Err("--name cannot contain the character ;".to_string());
        }
        for (label, port) in [
            ("--tunnel-v2-port", self.tunnel_v2_port),
            ("--tunnel-v3-port", self.tunnel_v3_port),
            ("--tunnel-v4-port", self.tunnel_v4_port),
        ] {
            if !(1024..=65534).contains(&port) {
                return Err(format!("{label} minimum is 1024 and maximum is 65534"));
            }
        }
        if self.max_clients < 2 {
            return Err("MaxClients minimum is 2".to_string());
        }
        if self.ip_limit < 1 {
            return Err("IpLimit minimum is 1".to_string());
        }
        if self.max_packet_size < 512 {
            return Err("MaxPacketSize minimum is 512".to_string());
        }
        if self.client_timeout < 30 {
            return Err("ClientTimeout minimum is 30".to_string());
        }
        if self.matchmaking_max_clients < 2 {
            return Err("MatchmakingMaxClients minimum is 2".to_string());
        }
        if self.matchmaking_client_timeout < 10 {
            return Err("MatchmakingClientTimeout minimum is 10".to_string());
        }
        if self.matchmaking_ip_limit < 1 {
            return Err("MatchmakingIpLimit minimum is 1".to_string());
        }
        if !(64..=2048).contains(&self.matchmaking_max_relay_bytes) {
            return Err("MatchmakingMaxRelayBytes minimum is 64 and maximum is 2048".to_string());
        }
        if self.tunnel_v4_enabled && self.matchmaking_max_relay_bytes > self.max_packet_size {
            return Err("MatchmakingMaxRelayBytes cannot exceed MaxPacketSize".to_string());
        }
        if !self.tunnel_v2_enabled && !self.tunnel_v3_enabled && !self.tunnel_v4_enabled && !self.peer_to_peer
        {
            return Err("No tunnel or peer to peer enabled.".to_string());
        }
        Ok(())
    }
}
