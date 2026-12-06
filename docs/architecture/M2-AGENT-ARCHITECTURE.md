# M2 Architecture — Autonomous Linux Agent

- **Status:** Proposed design (M2.1 — design only; not yet implemented)
- **Target milestone:** M2 — Autonomous Linux Agent
- **Baseline:** M1 CLI bootstrap (`keygen`, `config`, `version`) and verified two-node WireGuard tunnel ([M1 integration test report](../test-results/M1-INTEGRATION-TEST.md))
- **Related ADRs:**
  - [ADR-0001: Agent Privilege Boundary](decisions/ADR-0001-agent-privilege-boundary.md)
  - [ADR-0002: WireGuard Management Backend](decisions/ADR-0002-wireguard-management.md)
  - [ADR-0003: Agent Reconciliation & Failure Recovery](decisions/ADR-0003-agent-reconciliation.md)
  - Background: [ADR 0001 (M0): WireGuard Data Plane](../adr/0001-wireguard-data-plane.md), [ADR 0002 (M0): Linux-first](../adr/0002-linux-first.md)

---

## 1. Goals & Scope

M1 proved encrypted two-node WireGuard connectivity using manual key exchange, static `wg0.conf` generation, and manual `wg-quick up`. The goal of M2 is to introduce an autonomous, Linux-first Go daemon (`meshcore-agent`) that manages a local WireGuard interface and authorized peer state safely, idempotently, and with least privilege.

### In scope for M2
- Single Go binary providing both long-running daemon mode (`run`) and local CLI operational commands while preserving all M1 commands (`keygen`, `config`, `version`).
- systemd service lifecycle with graceful shutdown and restart behavior that preserves active tunnels.
- Declarative local configuration, state directory layout, structured logging, and read-only local status IPC.
- Least-privilege execution (`meshcore` service user + `CAP_NET_ADMIN`).
- Desired-state WireGuard reconciliation loop and failure recovery.
- Automated unit, mocked, isolated-namespace, failure, and security tests.

### Out of scope for M2 (deferred to M3–M5)
- Control-plane HTTP/gRPC server, remote device enrollment, and dynamic IPAM (M2/M3 control-plane work).
- Automatic peer endpoint discovery, STUN/ICE NAT traversal, and relay fallback (M4).
- Web dashboard and centralized RBAC/policy UI (M5).
- Windows, macOS, or mobile clients.
- Custom cryptography.

---

## 2. Agent Architecture

### 2.1 Single Binary with Role-Based Subcommands

MeshCore will ship a single Go binary, `meshcore-agent`, built from `./cmd/meshcore-agent`:

- **Daemon mode (`meshcore-agent run`)**: Long-running process managed by systemd. Owns the reconciliation loop, interacts with the Linux kernel WireGuard/network stack, and serves read-only runtime status over a local Unix domain socket.
- **Bootstrap & diagnostic CLI modes**: Short-lived invocations (`keygen`, `config`, `version`, plus proposed M2 commands `validate`, `status`, `peers list`, `interface status`, `service install`, `service status`).

**Why a single binary over separate CLI and daemon binaries:**
- One artifact to build, package, verify, and upgrade atomically.
- Shared configuration schema, validation code (`internal/config`), and WireGuard types (`internal/wireguard`) eliminate version skew between CLI and daemon.
- Read-only operator commands (`status`, `peers list`) communicate with the daemon over a local Unix socket rather than requiring `CAP_NET_ADMIN` for unprivileged inspection.

### 2.2 High-Level Component Layout

```text
+-------------------------------------------------------------------+
| /etc/meshcore/agent.json        /var/lib/meshcore/keys/private.key|
| (declarative desired state)     (0600, owned by meshcore)         |
+---------------+-------------------------------+-------------------+
                |                               |
                v                               v
+-------------------------------------------------------------------+
| meshcore-agent run (systemd, User=meshcore, CAP_NET_ADMIN)        |
|                                                                   |
|  [Config Loader & Strict Validator]                               |
|                 |                                                 |
|                 v                                                 |
|  [Reconciliation Engine] <----> [WireGuard Backend Interface]     |
|    (diff, retry, verify)          (wgctrl-go + netlink)           |
|                 |                             |                   |
|                 v                             v                   |
|  [Status Snapshot & Unix IPC]      [Linux Kernel: wg0 / mc0]      |
|   (/run/meshcore/agent.sock)                                      |
+-------------------------------------------------------------------+
                ^
                | (read-only status queries)
+---------------+---------------------------------------------------+
| meshcore-agent status / peers list / interface status             |
+-------------------------------------------------------------------+
```

### 2.3 Directory & File Layout (FHS)

| Path | Owner / Mode | Purpose |
|---|---|---|
| `/usr/local/bin/meshcore-agent` | `root:root` `0755` | Single MeshCore binary |
| `/etc/meshcore/agent.json` | `root:meshcore` `0640` | Declarative agent configuration (no private keys) |
| `/var/lib/meshcore/` | `meshcore:meshcore` `0700` | Persistent agent state directory |
| `/var/lib/meshcore/keys/private.key` | `meshcore:meshcore` `0600` | Node WireGuard private key (never transmitted or logged) |
| `/var/lib/meshcore/keys/public.key` | `meshcore:meshcore` `0644` | Node WireGuard public key |
| `/var/lib/meshcore/state.json` | `meshcore:meshcore` `0600` | Last-known-good metadata & reconcile status (no secrets) |
| `/run/meshcore/agent.sock` | `meshcore:meshcore` `0660` | Local Unix domain socket for read-only CLI queries |
| `/etc/systemd/system/meshcore-agent.service` | `root:root` `0644` | systemd unit definition |

**Configuration format:**
- Declarative JSON (`/etc/meshcore/agent.json`) with an explicit `"version": 1` schema field.
- JSON is parsable with Go's standard library (`encoding/json`) with zero third-party parser dependencies, deterministic serialization, and strict unknown-field rejection (`DisallowUnknownFields`). (An unresolved question in Section 8 evaluates adding YAML support later for human ergonomics.)
- **Rule:** `/etc/meshcore/agent.json` references `private_key_path` rather than embedding raw key material, so configuration files remain cleanly separable from secret key material.

Proposed configuration schema (illustrative):

```json
{
  "version": 1,
  "interface": {
    "name": "mc0",
    "address": "10.90.0.1/24",
    "listen_port": 51820,
    "mtu": 1420,
    "private_key_path": "/var/lib/meshcore/keys/private.key"
  },
  "reconcile": {
    "interval_seconds": 30,
    "handshake_stale_seconds": 180
  },
  "peers": [
    {
      "name": "node-b",
      "public_key": "<base64-wireguard-public-key>",
      "endpoint": "192.168.5.249:51820",
      "allowed_ips": ["10.90.0.2/32"],
      "persistent_keepalive_seconds": 25
    }
  ]
}
```

### 2.4 systemd Service Lifecycle

The agent runs as a dedicated systemd unit (`meshcore-agent.service`) configured with:

- `Type=notify` (the daemon signals `READY=1` via `$NOTIFY_SOCKET` using standard-library Unix datagram sockets once initial config validation and Unix socket binding succeed).
- `User=meshcore`, `Group=meshcore`
- `AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`
- `NoNewPrivileges=true`
- `UMask=0027`
- `RuntimeDirectory=meshcore`, `RuntimeDirectoryMode=0750`
- `StateDirectory=meshcore`, `StateDirectoryMode=0700`
- *(Note: `/etc/meshcore` is intentionally NOT placed in `ConfigurationDirectory=` so it remains `root:meshcore` `0750` with `agent.json` `0640`, read-only to `User=meshcore` under `ProtectSystem=strict`.)*
- `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true`
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`
- `Restart=on-failure`, `RestartSec=5s`
- `ExecReload=/bin/kill -HUP $MAINPID` (triggers safe config reload & immediate reconcile)

### 2.5 Logging & Observability

- Structured logging via Go standard library `log/slog` (JSON format when non-interactive / under systemd, human-readable text when attached to a TTY) written to `stdout`/`stderr` for `journald` collection.
- **Mandatory secret redaction:** Private keys and raw key file bytes are never passed to loggers, error wrappers, or status structs. A dedicated wrapper type (`RedactedKey`) implements `fmt.Stringer` and `slog.LogValuer` returning `"[REDACTED]"`.
- Local observability over `/run/meshcore/agent.sock` (HTTP-over-Unix-socket returning JSON status snapshots):
  - Daemon health (`starting`, `converged`, `degraded`, `retrying`).
  - Last successful reconciliation timestamp and last error summary.
  - Interface state (link up/down, MTU, listen port, configured addresses).
  - Per-peer telemetry (`public_key`, `endpoint`, `allowed_ips`, `latest_handshake`, `rx_bytes`, `tx_bytes`, derived liveness state: `active`, `idle`, `stale`, `never_connected`).
- No TCP metrics or HTTP listeners are exposed by default in M2.

### 2.6 Graceful Shutdown & Restart Behavior

- Upon `SIGTERM` or `SIGINT`:
  1. Cancel the reconciliation loop context so no new reconciliation cycles start.
  2. Allow any in-flight kernel apply operation to finish within a bounded shutdown window (e.g., 10 seconds).
  3. Flush final state metadata to `/var/lib/meshcore/state.json` and close `/run/meshcore/agent.sock`.
  4. Exit `0`.
- **Interface preservation invariant:** Daemon shutdown or restart **must not** delete or bring down the managed WireGuard interface (`mc0`/`wg0`). Existing kernel peer state and active encrypted sessions remain intact while the daemon restarts or upgrades.

---

## 3. WireGuard Management & Privilege Boundary Summary

- **WireGuard management:** Pure-Go kernel Netlink via `wgctrl-go` (WireGuard Generic Netlink) + `netlink` (`rtnetlink` for interface creation, MTU, UP/DOWN, IP addresses, and routes), encapsulated behind an internal Go `wireguard.Backend` interface. `wg-quick` and shell execution (`sh -c`) are explicitly prohibited in the daemon. See [ADR-0002](decisions/ADR-0002-wireguard-management.md).
- **Privilege boundary:** Single daemon running as non-root `meshcore` user with scoped `CAP_NET_ADMIN`, strict input validation before any kernel call, and `0600` private key protection. See [ADR-0001](decisions/ADR-0001-agent-privilege-boundary.md).

---

## 4. Reconciliation Engine & Failure Recovery Summary

The agent runs a continuous desired-state reconciliation loop:
1. Load & validate desired config (preserving last-known-good state if a reload is invalid).
2. Inspect kernel link, address, WireGuard device, and peer state.
3. Compute minimal diff (`Plan`) without disturbing unchanged healthy peers.
4. Apply only required changes incrementally.
5. Re-read and verify post-apply kernel state.
6. Retry transient failures with exponential backoff + jitter.

Crucially, **a WireGuard handshake timeout does not automatically trigger interface teardown or peer deletion**, because WireGuard handshakes occur on demand only when packets flow. See [ADR-0003](decisions/ADR-0003-agent-reconciliation.md) for the full state machine and recovery matrix covering all seven failure modes.

---

## 5. Proposed M2 CLI Interface

All M1 subcommands (`keygen`, `config`, `version`) are preserved without breaking changes.

Proposed M2 subcommands (not yet implemented):

| Command | Privilege / Transport | Purpose |
|---|---|---|
| `meshcore-agent run --config /etc/meshcore/agent.json` | `meshcore` + `CAP_NET_ADMIN` | Run the autonomous reconciliation daemon in the foreground (for systemd or local dev) |
| `meshcore-agent validate --config /etc/meshcore/agent.json` | Unprivileged (file read) | Validate configuration syntax, CIDRs, ports, interface names, and key path/permissions without touching the kernel |
| `meshcore-agent status` | Unix socket (`/run/meshcore/agent.sock`) | Print daemon health, last reconciliation timestamp, and any active errors |
| `meshcore-agent peers list` | Unix socket (`/run/meshcore/agent.sock`) | List configured peers, endpoints, allowed IPs, latest handshake age, transfer counters, and liveness state |
| `meshcore-agent interface status` | Unix socket (`/run/meshcore/agent.sock`) | Show managed interface name, admin/oper state, listen port, MTU, and assigned addresses |
| `meshcore-agent service install` | Root (`sudo`) | Install `meshcore` system user, directories, and `meshcore-agent.service` unit (requires explicit `--yes` or confirmation; never auto-starts without operator review unless explicitly requested) |
| `meshcore-agent service status` | Unprivileged (`systemctl`) | Check `meshcore-agent.service` systemd unit status and recent unit state |

---

## 6. Testing Strategy

All automated tests must be isolated so they **never interfere with existing host `wg0` interfaces or production networking**.

### 6.1 Unit Tests (unprivileged, CI-safe)
- Config schema parsing, `DisallowUnknownFields`, version checks, and semantic validation (interface name rules, port range, CIDR parsing, WireGuard base64 key format, overlapping `AllowedIPs` detection).
- Reconciliation diff (`Plan`) calculation: verify zero changes produce an empty plan (no-op), adding one peer does not modify existing peers, and removing a peer targets only that peer.
- Backoff calculator and handshake liveness classifier (`active` / `idle` / `stale`).
- Secret redaction tests confirming `private.key` contents never appear in formatted errors or `slog` JSON output.

### 6.2 Mocked WireGuard Backend Tests (unprivileged, CI-safe)
- In-memory fake implementation of `wireguard.Backend` simulating kernel link, IP, and WireGuard device/peer state.
- Verify idempotent multi-pass convergence, partial-apply recovery (e.g., link created succeeds, peer apply fails once, next tick completes), invalid reload fallback to last-known-good state, and preservation of healthy peers during unrelated peer edits.

### 6.3 Privileged Linux Integration Tests (isolated network namespace)
- Gated behind explicit build tag / environment opt-in (e.g., `//go:build linux && privileged` and `MESHCORE_PRIVILEGED_TESTS=1`).
- Creates a temporary Linux network namespace (`ip netns` / `unshare(CLONE_NEWNET)`) and uses an isolated test interface name (e.g., `mc-test0`) so host `wg0` and host routing tables are completely untouched.
- Verifies real kernel WireGuard interface creation, IP assignment, peer addition/update/removal via Netlink, and cleanup on namespace destruction.

### 6.4 Two-Node Integration Tests
- **Local two-namespace CI/dev test:** Two network namespaces connected via a `veth` pair on a single Linux host, running two `meshcore-agent run` instances with `mc-test0` and `10.99.0.0/24`, verifying handshake and ICMP ping across the encrypted tunnel.
- **Physical/VM two-host lab test:** Repeatable test on two Ubuntu hosts using a dedicated test interface (`mc-test0`) and non-overlapping test subnet (`10.99.0.0/24`) so existing `wg0` setups remain undisturbed.

### 6.5 Failure & Recovery Tests
- Interface deleted externally (`ip link del mc-test0` inside test netns) -> verify agent recreates link and restores peers.
- Interface set down externally (`ip link set mc-test0 down`) -> verify agent brings it back up.
- Peer handshake timeout -> verify agent keeps peer/interface intact and marks state `stale` rather than tearing down the tunnel.
- Daemon restart (`SIGTERM` followed by restart) -> verify `mc-test0` remains UP during downtime and active tunnel traffic experiences zero drops.
- Invalid config reload (`SIGHUP` with malformed JSON/CIDR) -> verify healthy tunnel remains active with last-known-good state.

### 6.6 Security Tests
- Input fuzzing / negative validation tests for command/argument injection strings (`wg0; rm -rf /`, `../`, spaces, oversized interface names `> 15` chars).
- Permission checks verifying private key files with permissive modes (e.g., `0644`) are rejected or flagged, and created runtime/state files strictly enforce `0600` / `0700`.
- Verify `CAP_NET_ADMIN` + `NoNewPrivileges=true` systemd constraints cannot write outside `/var/lib/meshcore` and `/run/meshcore`.

---

## 7. Proposed M2 Implementation Sequence

1. **M2.2 — Configuration & Validation Package (`internal/config`):** Implement versioned config struct, strict validation (interface names, `netip.Prefix`, `netip.AddrPort`, WireGuard key validation), and unit tests.
2. **M2.3 — WireGuard Backend Abstraction (`internal/wireguard`):** Define `Backend` interface, implement mocked in-memory backend for tests, and introduce vetted `wgctrl-go` + `netlink` Linux implementation (requires dependency approval for `go.mod`).
3. **M2.4 — Reconciliation Engine & Failure Recovery (`internal/agent`):** Implement `Plan` diff engine, state verification, exponential backoff, `SIGHUP` reload with last-known-good fallback, and full mocked failure tests.
4. **M2.5 — Daemon Lifecycle, IPC Socket, & CLI Subcommands (`cmd/meshcore-agent`):** Add `run`, `validate`, `status`, `peers list`, `interface status`, `slog` redacting logger, and `NOTIFY_SOCKET` readiness.
5. **M2.6 — Packaging, systemd Unit, & Isolated Integration Tests:** Add `service install` / `service status`, systemd unit template, network-namespace privileged tests, and two-node verification.

---

## 8. Unresolved Design Questions

1. **Config file format:** Start with JSON-only (`encoding/json`, zero dependencies) in M2.2, or permit a single YAML dependency (`gopkg.in/yaml.v3`) for operator readability?
2. **Managed interface name default:** Use `mc0` by default to avoid colliding with manual `wg0` configs, or `wg0` with an explicit safety check refusing to adopt an unmanaged interface?
3. **DNS endpoint resolution policy:** How frequently should hostname-based peer endpoints be re-resolved when a peer's handshake is stale (e.g., every 60s vs. on backoff)?
4. **M3 privilege-separation boundary:** When M3 adds remote control-plane API communication, should network API parsing move into a separate unprivileged process communicating with a `CAP_NET_ADMIN` helper over a Unix socket?

