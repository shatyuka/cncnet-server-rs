//! Command line interface.

use clap::builder::BoolishValueParser;
use clap::{ArgAction, Command, CommandFactory, FromArgMatches, Parser, value_parser};

use crate::config::{
    DEFAULT_CLIENT_TIMEOUT, DEFAULT_IP_LIMIT, DEFAULT_MASTER_ANNOUNCE_INTERVAL, DEFAULT_MASTER_SERVER_URL,
    DEFAULT_MATCHMAKING_CLIENT_TIMEOUT, DEFAULT_MATCHMAKING_IP_LIMIT, DEFAULT_MATCHMAKING_MAX_CLIENTS,
    DEFAULT_MATCHMAKING_MAX_RELAY_BYTES, DEFAULT_MAX_CLIENTS, DEFAULT_MAX_PACKET_SIZE,
    DEFAULT_MAX_PINGS_GLOBAL, DEFAULT_MAX_PINGS_PER_IP, DEFAULT_TUNNEL_V2_PORT, DEFAULT_TUNNEL_V3_PORT,
    DEFAULT_TUNNEL_V4_PORT, LogLevel, Settings,
};

#[derive(Debug)]
pub enum CliOutcome {
    Run(Settings),
    Help(String),
    Version(String),
}

pub fn parse(args: &[String]) -> Result<CliOutcome, String> {
    parse_with_command(args, true, cli_command)
}

#[cfg(test)]
fn parse_without_env(args: &[String], check_ip_support: bool) -> Result<CliOutcome, String> {
    parse_with_command(args, check_ip_support, cli_command_without_env)
}

fn parse_with_command(
    args: &[String],
    check_ip_support: bool,
    command: impl FnOnce() -> Command,
) -> Result<CliOutcome, String> {
    let argv = std::iter::once("cncnet-server".to_string()).chain(args.iter().cloned());
    let cli = match command()
        .try_get_matches_from(argv)
        .and_then(|matches| Cli::from_arg_matches(&matches))
    {
        Ok(cli) => cli,
        Err(err) => {
            return match err.kind() {
                clap::error::ErrorKind::DisplayHelp => Ok(CliOutcome::Help(err.to_string())),
                clap::error::ErrorKind::DisplayVersion => Ok(CliOutcome::Version(err.to_string())),
                _ => Err(err.to_string()),
            };
        }
    };
    let settings: Settings = cli.into();
    settings.validate()?;
    if check_ip_support {
        if settings.announce_ipv6 && !ipv6_supported() {
            return Err(
                "--announce-ipv6 is not supported on this system; set --announce-ipv6 false".to_string(),
            );
        }
        if settings.announce_ipv4 && !ipv4_supported() {
            return Err(
                "--announce-ipv4 is not supported on this system; set --announce-ipv4 false".to_string(),
            );
        }
    }
    Ok(CliOutcome::Run(settings))
}

fn parse_log_level(value: &str) -> Result<LogLevel, String> {
    LogLevel::from_name(value).ok_or_else(|| {
        format!(
            "invalid log level '{value}'; expected one of: trace, debug, info, warning, error, critical, none"
        )
    })
}

fn parse_master_url(value: &str) -> Result<String, String> {
    let parsed = url::Url::parse(value).map_err(|e| format!("invalid master server URL '{value}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "invalid master server URL '{value}': only http and https are supported"
        ));
    }
    Ok(value.to_string())
}

#[derive(Debug, Parser)]
#[command(name = "cncnet-server", version, about = "CnCNet server")]
struct Cli {
    /// Name of the server
    #[arg(short, long, value_name = "NAME")]
    name: String,

    /// Base port: V2 uses PORT, V3 PORT+1, V4 PORT+2
    #[arg(
        short = 'p',
        long,
        value_name = "PORT",
        value_parser = value_parser!(u16).range(..=65532)
    )]
    port: Option<u16>,

    /// Enable the V2 tunnel server
    #[arg(long, visible_alias = "v2", action = ArgAction::Set, num_args = 0..=1, default_value_t = true,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    tunnel_v2: bool,

    /// Port used for the V2 tunnel server (default 50000, or --port)
    #[arg(
        long,
        value_name = "PORT",
        value_parser = value_parser!(u16).range(1024..=65534)
    )]
    tunnel_v2_port: Option<u16>,

    /// Enable the V3 tunnel server
    #[arg(long, visible_alias = "v3", action = ArgAction::Set, num_args = 0..=1, default_value_t = true,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    tunnel_v3: bool,

    /// Port used for the V3 tunnel server (default 50001, or --port + 1)
    #[arg(
        long = "tunnel-v3-port",
        value_name = "PORT",
        value_parser = value_parser!(u16).range(1024..=65534)
    )]
    tunnel_v3_port: Option<u16>,

    /// Enable the V4 matchmaking server
    #[arg(long, visible_aliases = ["v4", "matchmaking"], action = ArgAction::Set, num_args = 0..=1, default_value_t = false,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    tunnel_v4: bool,

    /// Port used for the V4 matchmaking UDP server (default 50002, or --port + 2)
    #[arg(
        long,
        value_name = "PORT",
        value_parser = value_parser!(u16).range(1024..=65534)
    )]
    tunnel_v4_port: Option<u16>,

    /// Maximum clients allowed on the V4 matchmaking server
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_MATCHMAKING_MAX_CLIENTS as u64,
        value_parser = value_parser!(u64).range(2..)
    )]
    matchmaking_max_clients: u64,

    /// Idle timeout in seconds for V4 matchmaking clients
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = DEFAULT_MATCHMAKING_CLIENT_TIMEOUT,
        value_parser = value_parser!(u64).range(10..)
    )]
    matchmaking_client_timeout: u64,

    /// Maximum V4 matchmaking clients allowed per IP address
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_MATCHMAKING_IP_LIMIT as u64,
        value_parser = value_parser!(u64).range(1..=u64::from(u32::MAX))
    )]
    matchmaking_ip_limit: u64,

    /// Maximum bytes in a relayed V4 matchmaking negotiation packet
    #[arg(
        long,
        value_name = "BYTES",
        default_value_t = DEFAULT_MATCHMAKING_MAX_RELAY_BYTES as u64,
        value_parser = value_parser!(u64).range(64..=2048)
    )]
    matchmaking_max_relay_bytes: u64,

    /// Maximum clients allowed on the tunnel server
    #[arg(
        short = 'm',
        long,
        value_name = "N",
        default_value_t = DEFAULT_MAX_CLIENTS as u64,
        value_parser = value_parser!(u64).range(2..)
    )]
    max_clients: u64,

    /// Register to master server
    #[arg(long, action = ArgAction::Set, num_args = 0..=1, default_value_t = true,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    master_announce: bool,

    /// Master password
    #[arg(long, value_name = "PASSWORD", default_value = "", allow_hyphen_values = true)]
    master_password: String,

    /// Maintenance password
    #[arg(long, value_name = "PASSWORD", default_value = "", allow_hyphen_values = true)]
    maintenance_password: String,

    /// Master server URL
    #[arg(long, value_name = "URL", default_value = DEFAULT_MASTER_SERVER_URL, value_parser = parse_master_url)]
    master_server_url: String,

    /// Maximum clients allowed per IP address
    #[arg(
        short = 'i',
        long,
        value_name = "N",
        default_value_t = DEFAULT_IP_LIMIT as u64,
        value_parser = value_parser!(u64).range(1..=u64::from(u32::MAX))
    )]
    ip_limit: u64,

    /// Enable STUN NAT traversal server (UDP 3478)
    #[arg(long, action = ArgAction::Set, num_args = 0..=1, default_value_t = true,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    peer_to_peer: bool,

    /// Log level
    #[arg(long, value_name = "LEVEL", default_value = "warning", value_parser = parse_log_level)]
    log_level: LogLevel,

    /// Announce IPv6 address to master server
    #[arg(long, visible_alias = "ipv6", action = ArgAction::Set, num_args = 0..=1, default_value_t = false,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    announce_ipv6: bool,

    /// Announce IPv4 address to master server
    #[arg(long, visible_alias = "ipv4", action = ArgAction::Set, num_args = 0..=1, default_value_t = true,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    announce_ipv4: bool,

    /// Maximum accepted packet size
    #[arg(
        long,
        value_name = "BYTES",
        default_value_t = DEFAULT_MAX_PACKET_SIZE as u64,
        value_parser = value_parser!(u64).range(512..=u64::from(u32::MAX))
    )]
    max_packet_size: u64,

    /// Global ping reply budget per 60 seconds (continuously refilled)
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_PINGS_GLOBAL)]
    max_pings_global: u16,

    /// Ping requests answered per IP in a 60-second window
    #[arg(long, value_name = "N", default_value_t = DEFAULT_MAX_PINGS_PER_IP)]
    max_pings_per_ip: u16,

    /// Master server announce interval in seconds
    #[arg(long, value_name = "SECS", default_value_t = DEFAULT_MASTER_ANNOUNCE_INTERVAL,
          value_parser = value_parser!(u16).range(1..=3600))]
    master_announce_interval: u16,

    /// Client timeout in seconds
    #[arg(short = 't', long, value_name = "SECS", default_value_t = DEFAULT_CLIENT_TIMEOUT,
          value_parser = value_parser!(u64).range(30..))]
    client_timeout: u64,

    /// Exempt local source addresses from per-IP rate limits
    #[arg(long, action = ArgAction::Set, num_args = 0..=1, default_value_t = true,
          default_missing_value = "true", value_parser = BoolishValueParser::new())]
    local_ip_exempt: bool,
}

const ENV_VARS: &[(&str, &str)] = &[
    ("name", "CNCNET_NAME"),
    ("port", "CNCNET_PORT"),
    ("tunnel_v2", "CNCNET_TUNNEL_V2"),
    ("tunnel_v2_port", "CNCNET_TUNNEL_V2_PORT"),
    ("tunnel_v3", "CNCNET_TUNNEL_V3"),
    ("tunnel_v3_port", "CNCNET_TUNNEL_V3_PORT"),
    ("tunnel_v4", "CNCNET_TUNNEL_V4"),
    ("tunnel_v4_port", "CNCNET_TUNNEL_V4_PORT"),
    ("matchmaking_max_clients", "CNCNET_MATCHMAKING_MAX_CLIENTS"),
    ("matchmaking_client_timeout", "CNCNET_MATCHMAKING_CLIENT_TIMEOUT"),
    ("matchmaking_ip_limit", "CNCNET_MATCHMAKING_IP_LIMIT"),
    (
        "matchmaking_max_relay_bytes",
        "CNCNET_MATCHMAKING_MAX_RELAY_BYTES",
    ),
    ("max_clients", "CNCNET_MAX_CLIENTS"),
    ("master_announce", "CNCNET_MASTER_ANNOUNCE"),
    ("master_password", "CNCNET_MASTER_PASSWORD"),
    ("maintenance_password", "CNCNET_MAINTENANCE_PASSWORD"),
    ("master_server_url", "CNCNET_MASTER_SERVER_URL"),
    ("ip_limit", "CNCNET_IP_LIMIT"),
    ("peer_to_peer", "CNCNET_PEER_TO_PEER"),
    ("log_level", "CNCNET_LOG_LEVEL"),
    ("announce_ipv6", "CNCNET_ANNOUNCE_IPV6"),
    ("announce_ipv4", "CNCNET_ANNOUNCE_IPV4"),
    ("max_packet_size", "CNCNET_MAX_PACKET_SIZE"),
    ("max_pings_global", "CNCNET_MAX_PINGS_GLOBAL"),
    ("max_pings_per_ip", "CNCNET_MAX_PINGS_PER_IP"),
    ("master_announce_interval", "CNCNET_MASTER_ANNOUNCE_INTERVAL"),
    ("client_timeout", "CNCNET_CLIENT_TIMEOUT"),
    ("local_ip_exempt", "CNCNET_LOCAL_IP_EXEMPT"),
];

fn cli_command() -> Command {
    let mut command = Cli::command();
    for (id, env) in ENV_VARS {
        command = command.mut_arg(*id, |arg| {
            let arg = arg.env(*env);
            if *id == "master_password" || *id == "maintenance_password" {
                arg.hide_env_values(true)
            } else {
                arg
            }
        });
    }
    // Empty variables are treated as unset so wrappers can expose optional vars safely.
    for (id, env) in ENV_VARS {
        if std::env::var_os(env).is_some_and(|value| value.is_empty()) {
            command = command.mut_arg(*id, |arg| arg.env(None::<&'static str>));
        }
    }
    command
}

#[cfg(test)]
fn cli_command_without_env() -> Command {
    let mut command = cli_command();
    for (id, _) in ENV_VARS {
        command = command.mut_arg(*id, |arg| arg.env(None::<&'static str>));
    }
    command
}

impl From<Cli> for Settings {
    fn from(cli: Cli) -> Self {
        let base_port = cli.port;
        let tunnel_v2_port = cli.tunnel_v2_port.or(base_port).unwrap_or(DEFAULT_TUNNEL_V2_PORT);
        let tunnel_v3_port = cli
            .tunnel_v3_port
            .or_else(|| base_port.map(|port| port + 1))
            .unwrap_or(DEFAULT_TUNNEL_V3_PORT);
        let tunnel_v4_port = cli
            .tunnel_v4_port
            .or_else(|| base_port.map(|port| port + 2))
            .unwrap_or(DEFAULT_TUNNEL_V4_PORT);
        Self {
            name: cli.name,
            tunnel_v2_enabled: cli.tunnel_v2,
            tunnel_v3_enabled: cli.tunnel_v3,
            tunnel_v4_enabled: cli.tunnel_v4,
            tunnel_v2_port,
            tunnel_v3_port,
            tunnel_v4_port,
            matchmaking_max_clients: cli.matchmaking_max_clients as usize,
            matchmaking_client_timeout: cli.matchmaking_client_timeout,
            matchmaking_ip_limit: cli.matchmaking_ip_limit as usize,
            matchmaking_max_relay_bytes: cli.matchmaking_max_relay_bytes as usize,
            max_clients: cli.max_clients as usize,
            master_announce: cli.master_announce,
            master_password: cli.master_password,
            maintenance_password: cli.maintenance_password,
            master_server_url: cli.master_server_url,
            ip_limit: cli.ip_limit as usize,
            peer_to_peer: cli.peer_to_peer,
            log_level: cli.log_level,
            announce_ipv4: cli.announce_ipv4,
            announce_ipv6: cli.announce_ipv6,
            max_packet_size: cli.max_packet_size as usize,
            max_pings_global: cli.max_pings_global,
            max_pings_per_ip: cli.max_pings_per_ip,
            master_announce_interval: cli.master_announce_interval,
            client_timeout: cli.client_timeout,
            stun_port: crate::config::DEFAULT_STUN_PORT,
            local_ip_exempt: cli.local_ip_exempt,
        }
    }
}

fn ipv6_supported() -> bool {
    std::net::UdpSocket::bind("[::]:0").is_ok()
}

fn ipv4_supported() -> bool {
    std::net::UdpSocket::bind("0.0.0.0:0").is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(items: &[&str]) -> Result<Settings, String> {
        let args: Vec<String> = items.iter().map(|s| s.to_string()).collect();
        match parse_without_env(&args, false)? {
            CliOutcome::Run(settings) => Ok(settings),
            CliOutcome::Help(_) | CliOutcome::Version(_) => Err("not a run outcome".to_string()),
        }
    }

    #[test]
    fn defaults_are_sane() {
        let settings = run(&["--name", "DEV"]).unwrap();
        assert!(settings.tunnel_v2_enabled && settings.tunnel_v3_enabled);
        assert!(!settings.tunnel_v4_enabled);
        assert_eq!(settings.tunnel_v2_port, 50000);
        assert_eq!(settings.tunnel_v3_port, 50001);
        assert_eq!(settings.tunnel_v4_port, 50002);
        assert_eq!(settings.max_clients, 200);
        assert_eq!(settings.ip_limit, 8);
        assert_eq!(settings.max_packet_size, 2048);
        assert_eq!(settings.max_pings_global, 1024);
        assert_eq!(settings.max_pings_per_ip, 20);
        assert_eq!(settings.master_announce_interval, 60);
        assert_eq!(settings.client_timeout, 60);
        assert_eq!(settings.matchmaking_max_clients, 2000);
        assert_eq!(settings.matchmaking_client_timeout, 25);
        assert_eq!(settings.matchmaking_ip_limit, 32);
        assert_eq!(settings.matchmaking_max_relay_bytes, 1200);
        assert_eq!(settings.log_level, LogLevel::Warning);
        assert!(settings.master_announce && settings.peer_to_peer);
        assert!(settings.announce_ipv4);
        assert!(!settings.announce_ipv6);
        assert_eq!(settings.stun_port, 3478);
        assert!(settings.local_ip_exempt);
        assert_eq!(
            settings.master_server_url,
            "https://cncnet.org/api/v1/master-announce"
        );
    }

    #[test]
    fn long_and_short_options_parse() {
        let settings = run(&[
            "-n",
            "Standard",
            "--v2",
            "false",
            "--tunnel-v2-port",
            "51000",
            "--tunnel-v3-port",
            "51001",
            "--tunnel-v4",
            "true",
            "--tunnel-v4-port",
            "51002",
            "-m",
            "250",
            "-i",
            "10",
            "--max-packet-size",
            "4096",
            "--max-pings-global",
            "100",
            "--max-pings-per-ip",
            "5",
            "--master-announce-interval",
            "15",
            "-t",
            "90",
            "--log-level",
            "debug",
            "--master-password",
            "mpw",
            "--maintenance-password",
            "maint",
            "--master-announce",
            "false",
            "--peer-to-peer",
            "false",
            "--matchmaking-max-clients",
            "3000",
            "--matchmaking-client-timeout",
            "30",
            "--matchmaking-ip-limit",
            "16",
            "--matchmaking-max-relay-bytes",
            "1000",
            "--local-ip-exempt",
            "false",
        ])
        .unwrap();
        assert_eq!(settings.name, "Standard");
        assert!(!settings.tunnel_v2_enabled);
        assert_eq!(settings.tunnel_v2_port, 51000);
        assert_eq!(settings.tunnel_v3_port, 51001);
        assert!(settings.tunnel_v4_enabled);
        assert_eq!(settings.tunnel_v4_port, 51002);
        assert_eq!(settings.max_clients, 250);
        assert!(!settings.master_announce && !settings.peer_to_peer);
        assert!(settings.tunnel_v3_enabled);
        assert_eq!(settings.ip_limit, 10);
        assert_eq!(settings.max_packet_size, 4096);
        assert_eq!(settings.max_pings_global, 100);
        assert_eq!(settings.max_pings_per_ip, 5);
        assert_eq!(settings.master_announce_interval, 15);
        assert_eq!(settings.client_timeout, 90);
        assert_eq!(settings.matchmaking_max_clients, 3000);
        assert_eq!(settings.matchmaking_client_timeout, 30);
        assert_eq!(settings.matchmaking_ip_limit, 16);
        assert_eq!(settings.matchmaking_max_relay_bytes, 1000);
        assert!(!settings.local_ip_exempt);
        assert_eq!(settings.log_level, LogLevel::Debug);
        assert_eq!(settings.master_password, "mpw");
        assert_eq!(settings.maintenance_password, "maint");
    }

    #[test]
    fn base_port_sets_tunnel_ports_and_individual_overrides_win() {
        let derived = run(&["--name", "ports", "-p", "51000"]).unwrap();
        assert_eq!(derived.tunnel_v2_port, 51000);
        assert_eq!(derived.tunnel_v3_port, 51001);
        assert_eq!(derived.tunnel_v4_port, 51002);

        let long = run(&["--name", "ports", "--port", "52000"]).unwrap();
        assert_eq!(
            (long.tunnel_v2_port, long.tunnel_v3_port, long.tunnel_v4_port),
            (52000, 52001, 52002)
        );

        let overridden = run(&[
            "--name",
            "ports",
            "--port",
            "51000",
            "--tunnel-v2-port",
            "52000",
            "--tunnel-v4-port",
            "53000",
        ])
        .unwrap();
        assert_eq!(overridden.tunnel_v2_port, 52000);
        assert_eq!(overridden.tunnel_v3_port, 51001);
        assert_eq!(overridden.tunnel_v4_port, 53000);

        let reverse_override =
            run(&["--name", "ports", "--tunnel-v3-port", "53001", "--port", "51000"]).unwrap();
        assert_eq!(reverse_override.tunnel_v2_port, 51000);
        assert_eq!(reverse_override.tunnel_v3_port, 53001);
        assert_eq!(reverse_override.tunnel_v4_port, 51002);
    }

    #[test]
    fn base_port_range_allows_all_derived_tunnel_ports() {
        for port in [0u16, 1, 80, 1023, 1024] {
            let existing_overrides = run(&[
                "--name",
                "ports",
                "--port",
                &port.to_string(),
                "--tunnel-v2-port",
                "51000",
                "--tunnel-v3-port",
                "51001",
                "--tunnel-v4-port",
                "51002",
            ])
            .unwrap();
            assert_eq!(
                (
                    existing_overrides.tunnel_v2_port,
                    existing_overrides.tunnel_v3_port,
                    existing_overrides.tunnel_v4_port
                ),
                (51000, 51001, 51002)
            );
        }
        let high = run(&["--name", "ports", "--port", "65532"]).unwrap();
        assert_eq!(
            (high.tunnel_v2_port, high.tunnel_v3_port, high.tunnel_v4_port),
            (65532, 65533, 65534)
        );
        assert!(run(&["--name", "ports", "--port", "65533"]).is_err());
        assert!(run(&["--name", "ports", "-p", "65535"]).is_err());
    }

    #[test]
    fn boolean_options_accept_bare_and_explicit_values() {
        let enabled = run(&[
            "--name",
            "x",
            "--tunnel-v3",
            "false",
            "--tunnel-v2",
            "true",
            "--announce-ipv4",
            "false",
            "--announce-ipv6",
            "false",
            "--master-announce=false",
            "--peer-to-peer=true",
        ])
        .unwrap();
        assert!(!enabled.tunnel_v3_enabled && enabled.tunnel_v2_enabled);
        assert!(!enabled.announce_ipv4 && !enabled.announce_ipv6);
        assert!(!enabled.master_announce && enabled.peer_to_peer);

        let bare = run(&[
            "--name",
            "x",
            "--peer-to-peer",
            "--master-announce=false",
            "--tunnel-v2",
            "false",
            "--tunnel-v4",
            "false",
        ])
        .unwrap();
        assert!(!bare.master_announce && bare.peer_to_peer);
        assert!(!bare.tunnel_v2_enabled && bare.tunnel_v3_enabled);

        let aliases = run(&[
            "--name", "x", "--v2", "false", "--v3", "false", "--ipv4", "false", "--ipv6", "false",
        ])
        .unwrap();
        assert!(!aliases.tunnel_v2_enabled && !aliases.tunnel_v3_enabled);
        assert!(!aliases.announce_ipv4 && !aliases.announce_ipv6);

        let matchmaking = run(&[
            "--name",
            "x",
            "--tunnel-v2",
            "false",
            "--tunnel-v3",
            "false",
            "--matchmaking",
            "--peer-to-peer",
            "false",
        ])
        .unwrap();
        assert!(!matchmaking.tunnel_v2_enabled && !matchmaking.tunnel_v3_enabled);
        assert!(matchmaking.tunnel_v4_enabled);
    }

    #[test]
    fn validation_rejects_bad_values() {
        assert!(run(&[]).is_err());
        assert!(run(&["--name", ""]).is_err());
        assert!(run(&["--name", "a;b"]).unwrap_err().contains(';'));
        assert!(run(&["--name", "x", "--tunnel-v2-port", "1023"]).is_err());
        assert!(run(&["--name", "x", "--tunnel-v3-port", "1023"]).is_err());
        assert!(run(&["--name", "x", "--tunnel-v3-port", "65535"]).is_err());
        assert!(run(&["--name", "x", "--tunnel-v4-port", "1023"]).is_err());
        assert!(run(&["--name", "x", "-m", "1"]).is_err());
        assert!(run(&["--name", "x", "-i", "0"]).is_err());
        assert!(run(&["--name", "x", "--max-packet-size", "511"]).is_err());
        assert!(run(&["--name", "x", "-t", "29"]).is_err());
        assert!(run(&["--name", "x", "--master-announce-interval", "0"]).is_err());
        assert!(
            run(&[
                "--name",
                "x",
                "--tunnel-v3",
                "false",
                "--tunnel-v2",
                "false",
                "--peer-to-peer",
                "false",
            ])
            .unwrap_err()
            .contains("No tunnel or peer to peer enabled.")
        );
        assert!(run(&["--name", "x", "extra"]).is_err());
        assert!(run(&["--name", "x", "--max-pings-global", "70000"]).is_err());
        assert!(run(&["--name", "x", "--matchmaking-max-clients", "1"]).is_err());
        assert!(run(&["--name", "x", "--matchmaking-client-timeout", "9"]).is_err());
        assert!(run(&["--name", "x", "--matchmaking-ip-limit", "0"]).is_err());
        assert!(run(&["--name", "x", "--matchmaking-max-relay-bytes", "63"]).is_err());
        assert!(run(&["--name", "x", "--matchmaking-max-relay-bytes", "2049"]).is_err());
        assert!(
            run(&[
                "--name",
                "x",
                "--v4",
                "--max-packet-size",
                "512",
                "--matchmaking-max-relay-bytes",
                "2048"
            ])
            .unwrap_err()
            .contains("MatchmakingMaxRelayBytes cannot exceed MaxPacketSize")
        );
        assert!(
            run(&[
                "--name",
                "x",
                "--v4",
                "--max-packet-size",
                "512",
                "--matchmaking-max-relay-bytes",
                "512"
            ])
            .is_ok()
        );
        assert!(
            run(&[
                "--name",
                "x",
                "--tunnel-v3",
                "false",
                "--tunnel-v2",
                "false",
                "--v4",
                "true",
                "--peer-to-peer",
                "false",
            ])
            .is_ok()
        );
        assert!(run(&["--name", "x", "--log-level", "Bad"]).is_err());
        assert!(run(&["--name", "x", "--master-server-url", "notaurl"]).is_err());
        assert!(run(&["--name", "x", "--master-server-url", "ftp://example.com/"]).is_err());
        assert!(run(&["--name", "x", "-m", "1"]).is_err());
        assert!(run(&["--name", "x", "-m", "32767"]).is_ok());
        assert!(
            run(&[
                "--name",
                "x",
                "--master-password",
                "-pw",
                "--maintenance-password",
                "-maint"
            ])
            .is_ok()
        );
    }

    #[test]
    fn env_mapping_covers_all_cli_arguments() {
        let cli_ids: std::collections::BTreeSet<String> = Cli::command()
            .get_arguments()
            .map(|arg| arg.get_id().as_str().to_string())
            .collect();
        let env_ids: std::collections::BTreeSet<String> =
            ENV_VARS.iter().map(|(id, _)| (*id).to_string()).collect();
        assert_eq!(env_ids, cli_ids);
        assert_eq!(env_ids.len(), ENV_VARS.len());
        assert!(!env_ids.contains("help"));
        assert!(!env_ids.contains("version"));
        assert!(ENV_VARS.iter().all(|(_, name)| !name.contains("STUN_PORT")));
    }

    #[test]
    fn log_levels_help_and_version() {
        for level in LogLevel::NAMES {
            assert_eq!(
                parse_log_level(&level.to_ascii_lowercase()).unwrap(),
                parse_log_level(&level.to_ascii_uppercase()).unwrap()
            );
        }
        assert!(parse_log_level("info").is_ok());
        let args = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(matches!(
            parse(&args(&["--name", "x", "--help"])).unwrap(),
            CliOutcome::Help(_)
        ));
        assert!(matches!(
            parse(&args(&["--version"])).unwrap(),
            CliOutcome::Version(_)
        ));
    }
}
