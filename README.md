# cncnet-server

CnCNet tunnel server in Rust.

## Ports

- V2: UDP/TCP 50000
- V3: UDP 50001
- V4 matchmaking: UDP 50002 (opt-in)
- STUN: UDP 3478

The ports above are defaults. If the corresponding feature is enabled, make sure to allow its ports through the firewall.

## Build

```sh
cargo build --release
cargo test
```

## Run

```sh
cncnet-server --name "My Server"
```

```text
-n, --name <NAME>                            Server name (required)
-p, --port <PORT>                            Base port: V2 uses PORT, V3 PORT+1, V4 PORT+2
    --tunnel-v2, --v2 [BOOL]                 Enable V2 tunnel (default true)
    --tunnel-v2-port <PORT>                  V2 tunnel UDP and HTTP port (default 50000, or --port)
    --tunnel-v3, --v3 [BOOL]                 Enable V3 tunnel (default true)
    --tunnel-v3-port <PORT>                  V3 tunnel UDP port (default 50001, or --port + 1)
    --tunnel-v4, --v4, --matchmaking [BOOL]  Enable V4 matchmaking server (default false)
    --tunnel-v4-port <PORT>                  V4 matchmaking UDP port (default 50002, or --port + 2)
    --matchmaking-max-clients <N>            V4 matchmaking client limit, at least 2 (default 2000)
    --matchmaking-client-timeout <SECS>      V4 matchmaking idle timeout, at least 10 (default 25)
    --matchmaking-ip-limit <N>               V4 matchmaking clients per IP, at least 1 (default 32)
    --matchmaking-max-relay-bytes <BYTES>    Max relayed V4 negotiation packet, 64..=2048 and <= --max-packet-size (default 1200)
-m, --max-clients <N>                        Max tunnel clients (default 200)
    --master-announce [BOOL]                 Enable master heartbeats (default true)
    --master-password <PASSWORD>             Master heartbeat password
    --maintenance-password <PASSWORD>        Maintenance password
    --master-server-url <URL>                Master announce endpoint
-i, --ip-limit <N>                           Per-IP limit (default 8)
    --peer-to-peer [BOOL]                    Enable STUN (UDP 3478, default true)
    --local-ip-exempt [BOOL]                 Exempt local source IPs from rate limits (default true)
    --log-level <LEVEL>                      Log level (default warning)
    --announce-ipv4, --ipv4 [BOOL]           Announce IPv4 (default true)
    --announce-ipv6, --ipv6 [BOOL]           Announce IPv6 (default false)
    --max-packet-size <BYTES>                Max UDP payload (default 2048)
    --max-pings-global <N>                   Global ping replies per 60 seconds, refilled continuously (default 1024)
    --max-pings-per-ip <N>                   Ping replies per IP per 60-second window (default 20)
    --master-announce-interval <SECS>        Heartbeat/cleanup interval (default 60)
-t, --client-timeout <SECS>                  Client timeout (default 60)
-h, --help                                   Print help
-V, --version                                Print version
```

## Docker

Build and run with Docker Compose:

```sh
cp .env.example .env
docker compose up -d --build
```

Without Compose, pass the same file to `docker run`:

```sh
docker build -t cncnet-server .
docker run -d --name cncnet-server --env-file .env -p 50000:50000/udp -p 50000:50000/tcp -p 50001:50001/udp -p 50002:50002/udp -p 3478:3478/udp cncnet-server
```

## License

This project is licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE) for details.
