# Veld

A decentralized peer-to-peer mesh VPN. Connect your devices privately, anywhere, without trusting a middleman.

Traffic flows directly between your devices. When direct connection isn't possible, it routes through a relay peer that cannot read it — the coordination server never carries traffic. The coordination server is a thin public-key directory you can self-host or use as a managed service.

---

## How it's different

| | Tailscale | Veld |
|---|---|---|
| Traffic routing | Via relay if direct fails | Direct P2P for most NATs. Relay via a mesh peer when hole punching fails (e.g., symmetric NAT on both sides) — see [docs/RELAY.md](docs/RELAY.md). |
| Coord server sees traffic | No (DERP relays forward encrypted WireGuard packets) | Coord server never carries or reads traffic. It stores public keys, names, VPN addresses, subnet routes, network policy blobs, and hour-rounded last-seen on disk; endpoints are kept in memory only. |
| Source | Client open source | Daemon and client MIT; coord and relay servers source-available (BSL) |
| Runs without a server | No | Yes (static config or LAN mDNS) |
| IoT / OpenWrt | Yes (MIPSLE, ARMv6, ARMv7, ARM64) | Yes (MIPS, MIPSLE, ARMv6, ARMv7, ARM64) |

---

## Features

- **Custom Noise IK handshake** — Ed25519 identity keys, X25519 session keys, ChaCha20-Poly1305 encryption, forward secrecy
- **No WireGuard kernel module or daemon** — needs only the kernel TUN driver (kmod-tun on OpenWrt)
- **NAT traversal** — UDP hole-punching via ICE for most NATs. Where direct connection fails (symmetric NAT on both sides), traffic relays through a chosen mesh peer over a Noise IK-encrypted channel — never the coordination server. The relaying peer sees only encrypted packet sizes/timing, not content.
- **Three operating modes** — static config (no server), LAN mDNS discovery of listed peers, full coord server
- **Name-based routing** — `ping server1.veld` via local DNS stub
- **Subnet routing** — expose a whole LAN through one Veld node (IoT gateway)
- **TOFU key pinning** — peer fingerprints saved on first connect; mismatches blocked
- **IoT friendly** — builds for `linux/mips`, `linux/mipsle`, `linux/arm/v6`, `linux/arm/v7`, `linux/arm64`, OpenWrt

---

## Quick start — managed service

Install and log in with one command. The daemon connects to the coordinator, receives a VPN address, and creates a TUN interface for mesh traffic.

```sh
# On each machine
curl -fsSL https://get.veldmesh.io/install.sh | sh   # or download from releases
veld login                    # opens browser for auth
veld up                       # connects to the coordinator
```

The coordinator assigns a VPN address (e.g., `10.100.0.1`); the daemon then creates a TUN interface with that address and routes mesh traffic through it. The coordinator never sees packet contents. Data-plane forwarding in this mode is exercised by automated tests but has not yet been verified end-to-end on real hosts.

---

## Quick start — self-hosted coordination server

```sh
# Build and run the coordination server (Docker)
make docker
docker run -p 50051:50051 -v veld-coord-data:/data veld-coord:latest
```

> **Note on TLS:** the daemon connects with TLS by default and verifies the certificate against the host CA store. Give `veld-coord` a certificate with `-tls-cert cert.pem -tls-key key.pem`, or terminate TLS in front of it (e.g., a reverse proxy such as nginx, Caddy, or HAProxy). Without either it serves plaintext gRPC, and the daemon only connects to it with `tls_insecure = true` in its `[coord]` section — which sends the join token and all peer data in the clear, so keep that to a local test network.

Or without Docker:
```sh
./veld-coord --listen :50051 --db ./peers.db
```

> **Same TLS note applies:** pass `-tls-cert` and `-tls-key`, or put a TLS-terminating proxy in front.

> **Behind a load balancer:** if the coordination server sits behind a TCP load balancer that sends PROXY protocol (v1/v2), pass `-proxy-protocol-from` with the balancer's CIDR (e.g. `-proxy-protocol-from 10.0.0.0/24`). Rate limiting then sees each client's real address instead of the balancer's. Headers are accepted only from those CIDRs; other peers must not send one. Empty (the default) disables it.

# On each machine
veld login --server your-server:50051 --token -   # paste the token, then Enter
veld up

---

## Quick start — no server (static config)

Works when both machines have known IPs (VPS, port-forwarded router).

```toml
# config.toml on machine A
listen_addr = "0.0.0.0:51820"
vpn_ip      = "10.0.0.1/24"
name        = "machine-a"

[[peers]]
name     = "machine-b"
pubkey   = "base64-ed25519-pubkey-of-b"
endpoint = "1.2.3.4:51820"
vpn_ip   = "10.0.0.2"
```

```sh
veld-daemon --config config.toml
ping 10.0.0.2   # or: ping machine-b.veld
```

---

## Installing on Windows

Download `veld-<version>-windows_amd64.zip` from the [releases page](https://github.com/veldmesh/veld/releases) and extract it. The zip bundles `wintun.dll` — the signed Wintun driver library `veld-daemon` loads to create its TUN adapter — along with its license (`wintun-LICENSE.txt`). Keep `wintun.dll` in the same directory as `veld-daemon.exe`.

Run `veld-daemon` from an elevated terminal (Run as administrator): creating the adapter requires Administrator. Only `veld-daemon` needs elevation — `veld` and `veld-coord` run from a normal terminal. If `wintun.dll` is missing, `veld-daemon` exits with an error pointing to https://www.wintun.net/ — download it or re-extract the release zip.

---

## Architecture overview

```
┌─────────────────────────────────────────────────────┐
│  Your machine                                       │
│  ┌──────────────┐    UDP (encrypted)                │
│  │   kernel     │◄──────────────────────────────►   │
│  │  (routing)   │                          Peer B   │
│  └──────┬───────┘                                   │
│         │ TUN interface (10.0.0.1)                  │
│  ┌──────▼───────────────────────────────────────┐   │
│  │  veld-daemon                                 │   │
│  │  ┌──────────┐ ┌──────────┐ ┌─────────────┐   │   │
│  │  │ dataplane│ │ session  │ │ nat/ICE     │   │   │
│  │  │dispatcher│ │ (Noise)  │ │ traversal   │   │   │
│  │  └──────────┘ └──────────┘ └──────┬──────┘   │   │
│  └─────────────────────────────────┬─┘──────────│   │
│                                    │ gRPC (TLS) │   │
└────────────────────────────────────┼────────────┘───┘
                                     ▼
                            ┌─────────────────┐
                            │ veld-coord      │  ← stores: pubkeys,
                            │ (coord server)  │    names, VPN addrs,
                            └─────────────────┘    subnet routes,
                                                   network policy blobs,
                                                   hour-rounded last-seen
                                     ▲
                            optional dashboard
                            (self-host or managed)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design: crypto stack, handshake format, packet format, extension point interfaces, and NAT traversal flow.

### Coord TLS and the host CA store

The daemon's gRPC connection to the coordination server uses standard TLS and verifies the server certificate against the **host's system CA store** (not an embedded bundle). This means hosts — including OpenWrt routers — must have a current `ca-certificates` package installed. After industry-wide distrust of weak CA keys (e.g. the eMudhra roots removed by Go 1.26.10, Mozilla NSS, and major distros), stale trust stores can cause spurious TLS failures or, worse, accept distrusted roots. On OpenWrt, run `opkg update && opkg upgrade ca-certificates` to stay current.

> **Note:** `veld-coord` itself does not terminate TLS — it serves plaintext gRPC. To use TLS, terminate it in front of `veld-coord` (e.g., with a reverse proxy such as nginx, Caddy, or HAProxy) or, for testing only, set `tls_insecure = true` in the daemon's `[coord]` config section.

---

## Building from source

**Prerequisites:** Go 1.26.10+, `protoc`, `protoc-gen-go`, `protoc-gen-go-grpc`

```sh
make proto      # regenerate gen/ from proto/
make build      # build all binaries for host OS
make build-all  # cross-compile for all targets
make test
make docker     # build coord server Docker image
```

Cross-compile targets: `linux/amd64`, `linux/arm64`, `linux/arm/v7`, `linux/arm/v6`, `linux/mips`, `linux/mipsle`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`.

---

## Repository layout

```
core/
├── cmd/
│   ├── veld-daemon/   # daemon entrypoint
│   ├── veld-coord/    # CE coordination server entrypoint
│   └── veld/          # CLI control tool
├── internal/               # daemon internals (crypto, tun, session, nat, …)
├── coord/
│   ├── core/               # shared interfaces (PlanEnforcer, AccountStore, …)
│   ├── ce/                 # Community Edition (free tier) implementations
│   └── server/             # gRPC server, bbolt registry, signal bus
├── proto/                  # source .proto files
├── gen/                    # committed generated protobuf stubs
└── docs/                   # architecture, development, and protocol docs
```

---

## Coordination server: Community Edition

The CE coordination server (`veld-coord`) is fully self-hostable. All tier-enforcement logic lives behind the interfaces in `coord/core/` — the CE implementations are the complete implementations in this repo. There are no locked features or hidden toggles.

---

## Contributing

Contributions to the daemon, CLI, CE coord server, and docs are welcome. Please read [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md) before opening a PR — it covers the crypto invariants, extension point rules, and testing approach.

---

## License

The **daemon, CLI, tray app, embeddable library (`pkg/`), coordination client (`internal/coord`), relay client (`internal/relay`), protocol definitions (`proto/`, `gen/`) and tests** are licensed under the **MIT License**. Everything linked into the daemon is MIT, and the wire protocol is open.

The **coordination server** (`coord/`) is licensed under the **Business Source License 1.1 (BSL-1.1)**. The source is publicly available, but BSL is not an open source license. You may use it in production, including self-hosting, as long as you do not offer it to third parties on a hosted or embedded basis as a competing mesh VPN coordination service. Each version converts to Apache 2.0 four years after its release date.

The **relay server** (`relay/`, `cmd/veld-relay`) is licensed under BSL-1.1 on the same pattern: you may run it in production, but you may not offer it to third parties on a hosted, managed or embedded basis as a relay service or as part of a competing mesh VPN service. It converts to Apache 2.0 four years after each version's release.

See [`LICENSE`](LICENSE), [`coord/LICENSE`](coord/LICENSE), and [`relay/LICENSE`](relay/LICENSE) for full terms.






