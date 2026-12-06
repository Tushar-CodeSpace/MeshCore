# MeshCore

**Your network. Your infrastructure. Your control.**

MeshCore is a community-driven, self-hosted mesh networking project aiming to make secure private connectivity accessible without subscription fees or proprietary VPN infrastructure.

> **Project status: M2 Autonomous Linux Agent release candidate.** MeshCore is early-stage open-source software and is not yet production-ready for critical workloads. Do not claim feature parity with commercial mesh VPN platforms.

## Principles

- Free and open source (`AGPL-3.0-only`), with no paid editions or subscription-gated features.
- Self-hostable control plane; no mandatory vendor-operated cloud service.
- Standard, audited cryptography and protocols (WireGuard); no custom cryptography.
- Least-privilege access, explicit authorization, and secure defaults.
- Interoperability and transparent documentation.
- Community governance and contributions.

## Architecture

MeshCore separates coordination from packet transport:

- **Control plane (M3, planned):** coordinates device identity, authorization, address allocation, and peer configuration distribution without holding device private keys.
- **Linux agent (`cmd/meshcore-agent`, `internal/agent`, M2):** runs as a foreground systemd-managed daemon (`meshcore-agent run`), reads validated local JSON config (`/etc/meshcore/agent.json`), reconciles the dedicated `mc0` interface via Netlink/`wgctrl-go`, and exposes read-only local status over `/run/meshcore/agent.sock`.
- **Data plane (`internal/wireguard`, M1/M2):** WireGuard encrypted tunnels between peers (`mc0` in M2, or manual `wg0` in M1).
- **Relay (M5/later, planned):** optional self-hosted encrypted packet relay when direct peer connectivity is unavailable.

See [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md), [docs/architecture/THREAT_MODEL.md](docs/architecture/THREAT_MODEL.md), [docs/architecture/M2-AGENT-ARCHITECTURE.md](docs/architecture/M2-AGENT-ARCHITECTURE.md), [docs/architecture/M2-RECONCILIATION-ENGINE.md](docs/architecture/M2-RECONCILIATION-ENGINE.md), and [docs/architecture/M2-AUTONOMOUS-AGENT.md](docs/architecture/M2-AUTONOMOUS-AGENT.md).

## Current capabilities (implemented vs. planned)

### Implemented and tested (M1 + M2)

- **M1 bootstrap CLI (`keygen`, `config`, `version`):** generates local WireGuard keypairs (`0600` private key) and renders static `wg0.conf` files without modifying interfaces. Verified in a live two-node Ubuntu LAN test ([M1 integration report](docs/test-results/M1-INTEGRATION-TEST.md)).
- **M2.2 strict JSON configuration (`internal/config`, `validate`):** versioned `/etc/meshcore/agent.json` schema with duplicate-key rejection, unknown-field rejection, CIDR/overlap checks, default-route rejection, and `meshcore-agent validate`. See [docs/configuration/AGENT-CONFIGURATION.md](docs/configuration/AGENT-CONFIGURATION.md).
- **M2.3 WireGuard Netlink backend (`internal/wireguard`):** Linux `wgctrl-go` + `vishvananda/netlink` backend managing dedicated `mc0` with `meshcore:` ownership checks, `0600` non-symlink private key loading, and isolated network-namespace tests.
- **M2.4–M2.6 autonomous Linux agent (`internal/agent`, `cmd/meshcore-agent`, `deployments/systemd`, `scripts`):** desired-state reconciliation (`CreateInterface`, addresses, MTU, key/port, non-destructive peer upserts preserving unknown peers), bounded exponential backoff recovery, `SIGHUP` safe reload, read-only Unix status socket (`/run/meshcore/agent.sock`), operational CLI (`run`, `status`, `interface status`, `peers list`, `service status|install|uninstall`), hardened systemd service, and install/uninstall scripts. See [docs/operations/INSTALLATION.md](docs/operations/INSTALLATION.md) and [docs/test-results/M2-IMPLEMENTATION-REPORT.md](docs/test-results/M2-IMPLEMENTATION-REPORT.md).

### Planned (not yet implemented)

- Control-plane coordination, device enrollment, authorization, revocation, and dynamic IPAM (M3).
- Automatic peer endpoint discovery, NAT traversal, and relay fallback (M4).
- Web dashboard and centralized access policy management (M5).

## Development status

| Milestone | Scope | Status |
|---|---|---|
| M0 | Repository, architecture, contribution, and security baseline | Foundation complete (repo labels/branch protections pending) |
| M1 | WireGuard Foundation (Linux CLI bootstrap & two-node lab) | CLI, unit tests, docs, and [live two-node integration test](docs/test-results/M1-INTEGRATION-TEST.md) passed |
| M2 | Autonomous Linux agent (`mc0`, Netlink/wgctrl, systemd, IPC) | Release candidate implemented & tested ([M2 report](docs/test-results/M2-IMPLEMENTATION-REPORT.md)) |
| M3 | Control plane, device enrollment, and sync | Planned |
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

- Early-stage M2 release candidate; **not production-ready** for critical workloads.
- Local `/etc/meshcore/agent.json` configuration only — no control plane, remote device enrollment, revocation, or dynamic key/IP distribution (planned for M3).
- No automatic peer endpoint discovery, NAT traversal, or relay fallback (planned for M4).
- No automatic peer deletion (unknown peers on `mc0` are preserved), no exit-node (`0.0.0.0/0`, `::/0`) routing, no DNS management, and no firewall manipulation.
- No web dashboard or access policy engine (planned for M5).
- Linux-only (`CAP_NET_ADMIN` required for live Netlink management).
- M2 Netlink/reconciliation integration tests were verified in isolated Linux user+network namespaces (`mc-test0`); live systemd daemon deployment on the two-node lab remains unexecuted by design.

## Security

MeshCore is experimental. Do not expose future control-plane APIs to the public internet or use MeshCore for sensitive production traffic until a security review and stable release are published. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and open an issue before substantial changes.

## License

MeshCore is licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). See [LICENSE](LICENSE).
