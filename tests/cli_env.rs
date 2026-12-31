use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const ENV_VARS: &[&str] = &[
    "CNCNET_NAME",
    "CNCNET_PORT",
    "CNCNET_TUNNEL_V2",
    "CNCNET_TUNNEL_V2_PORT",
    "CNCNET_TUNNEL_V3",
    "CNCNET_TUNNEL_V3_PORT",
    "CNCNET_TUNNEL_V4",
    "CNCNET_TUNNEL_V4_PORT",
    "CNCNET_MATCHMAKING_MAX_CLIENTS",
    "CNCNET_MATCHMAKING_CLIENT_TIMEOUT",
    "CNCNET_MATCHMAKING_IP_LIMIT",
    "CNCNET_MATCHMAKING_MAX_RELAY_BYTES",
    "CNCNET_MAX_CLIENTS",
    "CNCNET_MASTER_ANNOUNCE",
    "CNCNET_MASTER_PASSWORD",
    "CNCNET_MAINTENANCE_PASSWORD",
    "CNCNET_MASTER_SERVER_URL",
    "CNCNET_IP_LIMIT",
    "CNCNET_PEER_TO_PEER",
    "CNCNET_LOG_LEVEL",
    "CNCNET_ANNOUNCE_IPV4",
    "CNCNET_ANNOUNCE_IPV6",
    "CNCNET_MAX_PACKET_SIZE",
    "CNCNET_MAX_PINGS_GLOBAL",
    "CNCNET_MAX_PINGS_PER_IP",
    "CNCNET_MASTER_ANNOUNCE_INTERVAL",
    "CNCNET_CLIENT_TIMEOUT",
    "CNCNET_LOCAL_IP_EXEMPT",
];

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_cncnet-server"));
    for name in ENV_VARS {
        command.env_remove(name);
    }
    command
}

fn run_with_timeout(mut command: Command, timeout: Duration) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn cncnet-server");
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().expect("poll child").is_some() {
            return child.wait_with_output().expect("collect output");
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().expect("collect killed output");
            panic!(
                "process timed out after {timeout:?}; stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_failure(output: &Output, needle: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "expected failure, stderr: {stderr}");
    assert!(stderr.contains(needle), "expected {needle:?} in stderr: {stderr}");
}

#[test]
fn password_env_values_are_hidden_from_help() {
    let output = run_with_timeout(
        {
            let mut command = binary();
            command
                .env("CNCNET_MASTER_PASSWORD", "master-secret")
                .env("CNCNET_MAINTENANCE_PASSWORD", "maintenance-secret")
                .arg("--help");
            command
        },
        Duration::from_secs(5),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success());
    assert!(!stdout.contains("master-secret"));
    assert!(!stdout.contains("maintenance-secret"));
    assert!(stdout.contains("[env: CNCNET_MASTER_PASSWORD]"));
    assert!(stdout.contains("[env: CNCNET_MAINTENANCE_PASSWORD]"));
}

#[test]
fn invalid_environment_values_are_rejected_for_every_option() {
    let cases = [
        ("CNCNET_PORT", "bad", "--port"),
        ("CNCNET_TUNNEL_V2", "bad", "--tunnel-v2"),
        ("CNCNET_TUNNEL_V2_PORT", "1", "--tunnel-v2-port"),
        ("CNCNET_TUNNEL_V3", "bad", "--tunnel-v3"),
        ("CNCNET_TUNNEL_V3_PORT", "1", "--tunnel-v3-port"),
        ("CNCNET_TUNNEL_V4", "bad", "--tunnel-v4"),
        ("CNCNET_TUNNEL_V4_PORT", "1", "--tunnel-v4-port"),
        ("CNCNET_MATCHMAKING_MAX_CLIENTS", "1", "--matchmaking-max-clients"),
        (
            "CNCNET_MATCHMAKING_CLIENT_TIMEOUT",
            "1",
            "--matchmaking-client-timeout",
        ),
        ("CNCNET_MATCHMAKING_IP_LIMIT", "0", "--matchmaking-ip-limit"),
        (
            "CNCNET_MATCHMAKING_MAX_RELAY_BYTES",
            "1",
            "--matchmaking-max-relay-bytes",
        ),
        ("CNCNET_MAX_CLIENTS", "1", "--max-clients"),
        ("CNCNET_MASTER_ANNOUNCE", "bad", "--master-announce"),
        (
            "CNCNET_MASTER_SERVER_URL",
            "ftp://example.com",
            "--master-server-url",
        ),
        ("CNCNET_IP_LIMIT", "0", "--ip-limit"),
        ("CNCNET_PEER_TO_PEER", "bad", "--peer-to-peer"),
        ("CNCNET_LOG_LEVEL", "bad", "--log-level"),
        ("CNCNET_ANNOUNCE_IPV4", "bad", "--announce-ipv4"),
        ("CNCNET_ANNOUNCE_IPV6", "bad", "--announce-ipv6"),
        ("CNCNET_MAX_PACKET_SIZE", "1", "--max-packet-size"),
        ("CNCNET_MAX_PINGS_GLOBAL", "bad", "--max-pings-global"),
        ("CNCNET_MAX_PINGS_PER_IP", "bad", "--max-pings-per-ip"),
        (
            "CNCNET_MASTER_ANNOUNCE_INTERVAL",
            "0",
            "--master-announce-interval",
        ),
        ("CNCNET_CLIENT_TIMEOUT", "1", "--client-timeout"),
        ("CNCNET_LOCAL_IP_EXEMPT", "bad", "--local-ip-exempt"),
    ];
    for (name, value, needle) in cases {
        let output = run_with_timeout(
            {
                let mut command = binary();
                command.env(name, value).args(["--name", "Env Test"]);
                command
            },
            Duration::from_secs(5),
        );
        assert_failure(&output, needle);
    }
}

#[test]
fn empty_environment_variables_do_not_override_defaults() {
    // Empty CNCNET_MAX_CLIENTS must be ignored rather than parsed as an empty integer.
    // With all transports disabled, validation provides a deterministic failure that
    // requires both env values to be parsed first.
    let output = run_with_timeout(
        {
            let mut command = binary();
            command
                .env("CNCNET_MAX_CLIENTS", "")
                .env("CNCNET_TUNNEL_V2", "false")
                .env("CNCNET_TUNNEL_V3", "false")
                .env("CNCNET_TUNNEL_V4", "false")
                .env("CNCNET_PEER_TO_PEER", "false")
                .args(["--name", "Direct"]);
            command
        },
        Duration::from_secs(5),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No tunnel or peer to peer enabled."),
        "expected validation error, stderr: {stderr}"
    );
    assert!(
        !stderr.contains("invalid value ''"),
        "empty env leaked into parser: {stderr}"
    );
    assert!(
        !stderr.contains("--max-clients"),
        "empty env was parsed: {stderr}"
    );
}

#[test]
fn cli_overrides_invalid_environment_values() {
    let output = run_with_timeout(
        {
            let mut command = binary();
            command
                .env("CNCNET_MAX_CLIENTS", "1")
                .env("CNCNET_LOG_LEVEL", "bad")
                .args(["--name", "CLI Server", "--max-clients", "500"]);
            command
        },
        Duration::from_secs(5),
    );
    assert_failure(&output, "invalid value 'bad' for '--log-level");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("'--max-clients"));
}

#[test]
fn invalid_environment_name_is_rejected_by_validation() {
    let output = run_with_timeout(
        {
            let mut command = binary();
            command.env("CNCNET_NAME", "bad;name");
            command
        },
        Duration::from_secs(5),
    );
    assert_failure(&output, "cannot contain");
}

#[test]
fn all_valid_environment_values_are_accepted_before_cli_error() {
    let output = run_with_timeout(
        {
            let mut command = binary();
            command
                .env("CNCNET_NAME", "Env Server")
                .env("CNCNET_TUNNEL_V2", "false")
                .env("CNCNET_TUNNEL_V3", "true")
                .env("CNCNET_TUNNEL_V4", "true")
                .env("CNCNET_TUNNEL_V2_PORT", "52000")
                .env("CNCNET_TUNNEL_V3_PORT", "52001")
                .env("CNCNET_TUNNEL_V4_PORT", "52002")
                .env("CNCNET_MATCHMAKING_MAX_CLIENTS", "3000")
                .env("CNCNET_MATCHMAKING_CLIENT_TIMEOUT", "30")
                .env("CNCNET_MATCHMAKING_IP_LIMIT", "16")
                .env("CNCNET_MATCHMAKING_MAX_RELAY_BYTES", "1000")
                .env("CNCNET_MAX_CLIENTS", "250")
                .env("CNCNET_MASTER_ANNOUNCE", "false")
                .env("CNCNET_MASTER_PASSWORD", "env-master")
                .env("CNCNET_MAINTENANCE_PASSWORD", "env-maintenance")
                .env("CNCNET_MASTER_SERVER_URL", "https://example.com/announce")
                .env("CNCNET_IP_LIMIT", "10")
                .env("CNCNET_PEER_TO_PEER", "false")
                .env("CNCNET_LOG_LEVEL", "debug")
                .env("CNCNET_ANNOUNCE_IPV4", "false")
                .env("CNCNET_ANNOUNCE_IPV6", "false")
                .env("CNCNET_MAX_PACKET_SIZE", "4096")
                .env("CNCNET_MAX_PINGS_GLOBAL", "100")
                .env("CNCNET_MAX_PINGS_PER_IP", "5")
                .env("CNCNET_MASTER_ANNOUNCE_INTERVAL", "15")
                .env("CNCNET_CLIENT_TIMEOUT", "90")
                .env("CNCNET_LOCAL_IP_EXEMPT", "false")
                .args(["--log-level=invalid"]);
            command
        },
        Duration::from_secs(5),
    );
    assert_failure(&output, "invalid value 'invalid' for '--log-level");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("invalid value '250'"));
}
