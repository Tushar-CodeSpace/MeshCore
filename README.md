# MeshCore

**Your network. Your infrastructure. Your control.**

MeshCore is a community-driven, self-hosted mesh networking project aiming to make secure private connectivity accessible without subscription fees or proprietary VPN infrastructure.

> **Project status: early development (M1 — WireGuard Foundation).** MeshCore is not production-ready. M1 provides a local Linux CLI helper for WireGuard key generation and configuration rendering. Do not use it to protect production systems yet.

## Principles

- Free and open source (`AGPL-3.0-only`), with no paid editions or subscription-gated features.
- Self-hostable control plane; no mandatory vendor-operated cloud service.
- Standard, audited cryptography and protocols (WireGuard); no custom cryptography.
- Least-privilege access, explicit authorization, and secure defaults.
- Interoperability and transparent documentation.
- Community governance and contributions.

## Architecture

MeshCore separates coordination from packet transport:

- **Control plane (M2, planned):** coordinates device identity, authorization, address allocation, and peer configuration distribution without holding device private keys.
- **Linux agent (`cmd/meshcore-agent`, M1 bootstrap / M3 daemon):** currently provides the M1 CLI bootstrap helper; in future milestones it will synchronize authorized peer state and manage the local WireGuard interface idempotently.
- **Data plane (`internal/wireguard`, M1):** WireGuard encrypted tunnels between peers.
- **Relay (M4, planned):** optional self-hosted encrypted packet relay when direct peer connectivity is unavailable.

See [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md) and [docs/architecture/THREAT_MODEL.md](docs/architecture/THREAT_MODEL.md) for details.

## Current M1 capabilities (tested vs. planned)

### Implemented and tested (M1)

The current `meshcore-agent` CLI (`cmd/meshcore-agent/main.go`) and `internal/wireguard` package implement:

- `meshcore-agent keygen`: invokes `wg genkey` and `wg pubkey` (via `wireguard-tools`) to generate a local WireGuard keypair (`private.key` with `0600` permissions, `public.key` with `0644` permissions), refusing to overwrite existing private keys.
- `meshcore-agent config`: validates interface parameters (`--private-key-file`, `--address`, `--listen-port`) and optional peer parameters (`--peer-public-key`, `--peer-endpoint`, `--allowed-ips`), then writes a WireGuard configuration file with `0600` permissions while refusing to overwrite existing files.
- `meshcore-agent version`: prints the current build label (`meshcore-agent dev (M1)`).
- **Verified two-node tunnel:** Bidirectional encrypted WireGuard connectivity (`wg0` over UDP `51820`, `10.90.0.0/24`) has been manually verified between two Ubuntu hosts (`Nido-pc` and `nido-NUC13ANHi5`) with active handshakes and 0% packet loss. See [docs/test-results/M1-INTEGRATION-TEST.md](docs/test-results/M1-INTEGRATION-TEST.md).

M1 deliberately **does not** modify host network interfaces, routing tables, firewall rules, or systemd services automatically.

### Planned (not yet implemented)

- Control-plane coordination, device enrollment, authorization, and address allocation (M2).
- Autonomous Linux agent daemon and configuration sync (M3).
- Automatic peer endpoint discovery, NAT traversal, and relay fallback (M4).
- Web dashboard and access policy management (M5).

## Development status

| Milestone | Scope | Status |
|---|---|---|
| M0 | Repository, architecture, contribution, and security baseline | Foundation complete (repo labels/branch protections pending) |
| M1 | WireGuard Foundation (Linux CLI bootstrap & two-node lab) | CLI, unit tests, docs, and [live two-node integration test](docs/test-results/M1-INTEGRATION-TEST.md) passed |
| M2 | Control plane and device enrollment | Planned |
| M3 | Linux agent daemon and configuration sync | Planned |
| M4 | Peer discovery, NAT traversal, and relay fallback | Planned |
| M5 | Web dashboard and policy management | Planned |

See [docs/ROADMAP.md](docs/ROADMAP.md) for the full milestone checklist.

## Ubuntu installation instructions

### Prerequisites

- Ubuntu Linux with kernel WireGuard support (standard in Ubuntu 20.04+ kernels)
- `git`
- `wireguard-tools` (`wg` and `wg-quick`)
- Go `1.23` or newer (required by `go.mod`)
- `sudo` / root privileges (only needed later when activating a WireGuard interface with `wg-quick`)

Install Git and WireGuard tools on Ubuntu:

```bash
sudo apt update
sudo apt install -y git wireguard-tools
```

Check your Go version (`go version`). If Go `1.23+` is not installed (or your Ubuntu `apt` repository provides an older version), install Go `1.23+` from the official Go downloads (`https://go.dev/dl/`):

```bash
GO_VERSION=1.23.6
curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf /tmp/go.tar.gz
rm -f /tmp/go.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
export PATH=$PATH:/usr/local/go/bin
go version
```

Clone the repository:

```bash
git clone https://github.com/Tushar-CodeSpace/MeshCore.git
cd MeshCore
```

## Build instructions

Build using the `Makefile` target or directly with `go build`:

```bash
make build
# or:
go build -o bin/meshcore-agent ./cmd/meshcore-agent
```

Verify the binary:

```bash
./bin/meshcore-agent version
```

## Test instructions

Run formatting check, static analysis, and Go unit tests:

```bash
gofmt -l ./cmd ./internal
go vet ./...
go test -v ./...
```

Or via `Makefile`:

```bash
make vet
make test
```

## Two-node WireGuard integration test

Full step-by-step instructions are in:

- [docs/M1-WIREGUARD-FOUNDATION.md](docs/M1-WIREGUARD-FOUNDATION.md) (overview and topology for Node A & Node B)
- [docs/SECOND-MACHINE-SETUP.md](docs/SECOND-MACHINE-SETUP.md) (exact setup commands for a second Ubuntu machine)
- [docs/test-results/M1-INTEGRATION-TEST.md](docs/test-results/M1-INTEGRATION-TEST.md) (recorded passing two-node test results from 2026-12-06)

Summary workflow (never copy private keys between machines):

1. **On both Node A and Node B**, generate local keys:
   ```bash
   ./bin/meshcore-agent keygen --out-dir "$HOME/.config/meshcore/keys"
   cat "$HOME/.config/meshcore/keys/public.key"
   ```
2. **Exchange public keys only** between Node A and Node B.
3. **Render `wg0.conf` on each node** (example: Node A `10.90.0.1/24`, Node B `10.90.0.2/24`):
   ```bash
   # On Node A:
   ./bin/meshcore-agent config \
     --private-key-file "$HOME/.config/meshcore/keys/private.key" \
     --address 10.90.0.1/24 \
     --listen-port 51820 \
     --peer-public-key "<NODE_B_PUBLIC_KEY>" \
     --peer-endpoint "<NODE_B_PUBLIC_IP>:51820" \
     --allowed-ips 10.90.0.2/32 \
     --output "$HOME/wg0.conf"
   ```
4. **Inspect, activate, and test** on both hosts (ensure UDP `51820` is permitted by firewalls):
   ```bash
   sudo install -m 600 "$HOME/wg0.conf" /etc/wireguard/wg0.conf
   sudo wg-quick up wg0
   sudo wg show
   ip address show wg0
   ping -c 4 10.90.0.2   # from Node A
   ```
5. **Tear down after testing:**
   ```bash
   sudo wg-quick down wg0
   ```

## Current limitations

- Experimental M1 bootstrap helper only; **not production-ready**.
- Does not activate interfaces, configure routes, manage firewall rules, or run as a daemon.
- No control plane, device enrollment, authentication, revocation, or automated key exchange (planned for M2/M3).
- No NAT traversal, peer endpoint discovery, or relay fallback (planned for M4).
- No web dashboard or access policy engine (planned for M5).
- Linux-only (`wireguard-tools` required).
- The M1 two-node integration test was verified manually over LAN (`192.168.5.0/24`); automated CI integration testing across live hosts is not yet implemented.

## Security

MeshCore is experimental. Do not expose future control-plane APIs to the public internet or use MeshCore for sensitive production traffic until a security review and stable release are published. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and open an issue before substantial changes.

## License

MeshCore is licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). See [LICENSE](LICENSE).
