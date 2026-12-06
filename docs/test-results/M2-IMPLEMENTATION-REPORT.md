# M2 Implementation Report — Autonomous Linux Agent

- **Date:** 2026-12-06
- **Milestone:** M2 — Autonomous Linux Agent (`M2.1`–`M2.6`)
- **Repository:** `https://github.com/Tushar-CodeSpace/MeshCore`
- **Status:** M2 Release Candidate implemented & verified locally (uncommitted working-tree changes; live host service not activated)

---

## 1. M2.4 Implementation Results (Desired-State Reconciliation)

Implemented in `internal/agent` (`state.go`, `planner.go`, `executor.go`, `reconcile.go`):
- Builds canonical `DesiredState` from validated `config.Config` without storing private key bytes.
- Inspects live kernel state (`InspectInterface` + `ListPeers`) via `wireguard.Backend`.
- Computes minimal, order-independent diffs (`BuildPlan`) across interface creation, MTU, missing addresses, device key/port, link activation, and peer updates.
- Preserves unchanged peers (`Plan.PreservedPeers`) and preserves unknown/unmanaged peers (`Plan.UnknownPeers`, never deleted).
- Verifies post-apply convergence (`IsNoOp()`) and reports step-level `ApplyResult` flags for partial-failure recovery.

---

## 2. M2.5 Implementation Results (Autonomous Linux Agent)

Implemented in `internal/agent` (`agent.go`, `lifecycle.go`, `monitor.go`, `recovery.go`, `status.go`):
- Foreground daemon lifecycle (`Agent.Run`) with initial fail-closed config validation, initial reconciliation, periodic monitoring/reconcile loop, and `$NOTIFY_SOCKET` systemd readiness (`READY=1`, `RELOADING=1`, `STOPPING=1`).
- Signal handling: `SIGTERM`/`SIGINT` graceful shutdown preserving active WireGuard interfaces (`mc0`), and `SIGHUP` reload preserving last known-good state on invalid config reloads.
- Handshake classification (`active`, `idle`, `stale`, `never_connected`) that never treats idle/stale handshakes as broken tunnels.
- Bounded exponential backoff with ±20% jitter (`1s`–`60s`) for transient failure recovery.
- Structured `log/slog` logging (`debug`, `info`, `warn`, `error`) with `PrivateKey` redaction (`[REDACTED]`).

---

## 3. M2.6 Implementation Results (systemd, IPC, CLI, Scripts, & Docs)

- **systemd unit:** `deployments/systemd/meshcore-agent.service` (`Type=notify`, `User=meshcore`, `Group=meshcore`, `AmbientCapabilities=CAP_NET_ADMIN`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`).
- **Unix socket status IPC:** `internal/agent/ipc.go` exposes read-only HTTP-over-Unix-socket `GET` endpoints (`/v1/status`, `/v1/interface`, `/v1/peers`) at `/run/meshcore/agent.sock` (`0660`), rejecting non-GET requests and oversized payloads.
- **Installation/uninstallation scripts:** `scripts/install.sh` and `scripts/uninstall.sh` (idempotent, verified with `bash -n`, not executed on the live development host).
- **Operational documentation:** `docs/architecture/M2-RECONCILIATION-ENGINE.md`, `docs/architecture/M2-AUTONOMOUS-AGENT.md`, `docs/operations/INSTALLATION.md`, `docs/operations/CONFIGURATION.md`, `docs/operations/TROUBLESHOOTING.md`, plus updated `README.md` and `docs/ROADMAP.md`.

---

## 4. Final Architecture

- `cmd/meshcore-agent`: Single Go binary containing M1 bootstrap tools and M2 daemon/operational CLI.
- `internal/config`: Strict JSON decoder (rejecting unknown fields, duplicate keys, trailing data, empty input) and semantic validator (`/etc/meshcore/agent.json`, default interface `mc0`).
- `internal/wireguard`: `Backend` interface, Linux `wgctrl-go` + `vishvananda/netlink` backend, non-Linux stub, `0600` non-symlink `PrivateKey` loader, and `meshcore:` `IFLA_IFALIAS` ownership checks.
- `internal/agent`: Desired-state planner, executor, reconciler, backoff recovery, status store, `slog` lifecycle, and Unix socket IPC server.

---

## 5. Commands Implemented

Preserved M1/M2.2 commands:
- `meshcore-agent keygen`
- `meshcore-agent config`
- `meshcore-agent validate`
- `meshcore-agent version` (`meshcore-agent dev (M2)`)

Added M2.5/M2.6 commands:
- `meshcore-agent run`
- `meshcore-agent status`
- `meshcore-agent interface status`
- `meshcore-agent peers list`
- `meshcore-agent service status`
- `meshcore-agent service install`
- `meshcore-agent service uninstall`

---

## 6. systemd Security Settings

- Non-root execution: `User=meshcore`, `Group=meshcore`
- Scoped capability: `AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`, `NoNewPrivileges=true` *(note: `CAP_NET_ADMIN` remains a privileged networking capability)*
- Directory isolation: `ConfigurationDirectory=meshcore` (`0750`), `StateDirectory=meshcore` (`0700`), `RuntimeDirectory=meshcore` (`0750`)
- System hardening: `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true`, `RestrictSUIDSGID=true`, `LockPersonality=true`, `MemoryDenyWriteExecute=true`, `RestrictNamespaces=true`, `RestrictRealtime=true`, `SystemCallArchitectures=native`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`

---

## 7. Dependency Changes

- `golang.zx2c4.com/wireguard/wgctrl` `v0.0.0-20241231184526-a9ab2273dd10`
- `github.com/vishvananda/netlink` `v1.3.1`

No other direct dependencies were added.

---

## 8. Test Results

Verified on `go1.26.8 linux/amd64` with `go test -count=1 -v ./...`:
- `cmd/meshcore-agent`: **3/3 passed** (`0.005s`) — `TestValidateConfigFile`, `TestCLIStatusAndPeersFormatting`, `TestSystemdUnitMatchesDeploymentFile`
- `internal/agent`: **8/8 passed** (`0.110s`; also passed `go test -race -count=1 ./internal/agent` in `2.146s`) — `TestBackoffBoundsAndReset`, `TestClassifyPeerHandshake`, `TestAgentLifecycleReloadRecoveryAndIPC`, `TestReconcilerInIsolatedNetns`, `TestDesiredStateCanonicalAndSecretFree`, `TestReconcilerConvergenceIdempotencyAndPreservation`, `TestReconcilerPartialFailureRecoveryAndOwnershipGuard`
- `internal/config`: **4/4 top-level tests (29 invalid subtests) passed** (`0.004s`)
- `internal/wireguard`: **9/9 passed** (`0.109s`) — unit tests, mocked backend tests, M1 config tests, and isolated Linux netns tests
- `go vet ./...`: **Passed**
- `GOOS=darwin go build ./cmd/meshcore-agent ./internal/...`: **Passed** (non-Linux stub cross-compilation verified)
- `make build`: **Passed** (`./bin/meshcore-agent version` -> `meshcore-agent dev (M2)`)
- `bash -n scripts/install.sh scripts/uninstall.sh`: **Passed**
- `systemd-analyze verify deployments/systemd/meshcore-agent.service`: Zero directive/syntax warnings on the unit file (only reports `/usr/local/bin/meshcore-agent` is not yet installed on the host, as expected).

---

## 9. Integration Test Results

- `TestLinuxBackendInIsolatedNetns` (`internal/wireguard`, `mc-test0`) — **PASSED** inside `CLONE_NEWUSER | CLONE_NEWNET`: verified interface creation, duplicate refusal, IPv4/IPv6 addressing, `SetInterfaceUp`, `0600` private key load + `ConfigureDevice`, incremental peer add/update/remove without interface reset, unmanaged interface refusal (`ErrOwnershipMismatch`), non-WireGuard refusal (`ErrInterfaceNotWireGuard`), and authorized deletion.
- `TestReconcilerInIsolatedNetns` (`internal/agent`, `mc-test0`) — **PASSED** inside `CLONE_NEWUSER | CLONE_NEWNET`: verified initial convergence, second-pass idempotency (`IsNoOp()`), and recovery from `LinkSetDown` drift without recreating the interface or losing peers.
- **Host safety check:** `ip link show type wireguard` confirmed host `wg0` remained completely untouched (`UP`, `mtu 1420`).

---

## 10. Security Review

- Private keys are loaded only via `LoadPrivateKey` (`O_NOFOLLOW`, regular file check, `0600` or stricter, `wgtypes.ParseKey`), wrapped in `[REDACTED]` types, never stored in JSON/plans/status, and never echoed in errors or `slog` logs.
- `wg0` is explicitly rejected by `ValidateInterfaceName`; existing unmanaged interfaces without `meshcore:` `IFLA_IFALIAS` are refused (`ErrOwnershipMismatch`).
- Unix status socket (`/run/meshcore/agent.sock`) enforces `0660`, `GET`-only, 1 KiB request cap, and 2s timeouts.
- Zero shell execution (`sh -c`) or `wg-quick` calls in the agent or Netlink backend.

---

## 11. Known Limitations

- Local `/etc/meshcore/agent.json` configuration only (no remote control plane yet).
- Unknown peers on `mc0` are preserved and never automatically deleted.
- No automatic Linux route management beyond connected subnet routes, no firewall rules, no exit-node (`0.0.0.0/0`, `::/0`) routing, no NAT traversal, and no relay fallback.
- Live systemd daemon deployment across the two physical Ubuntu nodes (`Nido-pc` and `nido-NUC13ANHi5`) was intentionally not executed on the development machines during M2 implementation.

---

## 12. Acceptance Criteria Checklist

1. [x] Foreground Linux daemon (`meshcore-agent run`)
2. [x] Strict config loading & validation (`internal/config`, `validate`)
3. [x] Exclusive management of owned `mc0` interface (`meshcore:` alias + `wg0` exclusion)
4. [x] WireGuard configured via Netlink/`wgctrl-go` without shell commands
5. [x] Applies desired peer configurations
6. [x] Detects and corrects supported configuration drift
7. [x] Idempotent reconciliation (`IsNoOp()` verified)
8. [x] Unknown peers preserved
9. [x] Partial failure recovery with bounded exponential backoff + jitter
10. [x] `SIGHUP` reload preserves last known-good state on invalid config
11. [x] Monitors interface and peer handshake/transfer health
12. [x] CLI status commands (`status`, `interface status`, `peers list`)
13. [x] Restricted read-only Unix socket (`/run/meshcore/agent.sock`, `0660`)
14. [x] Hardened systemd unit (`deployments/systemd/meshcore-agent.service`)
15. [x] Idempotent `scripts/install.sh` and `scripts/uninstall.sh` documented and syntax-checked
16. [x] Private keys protected (`0600`, no symlinks, redacted)
17. [x] Unit, mocked, race, and isolated netns integration tests pass
18. [x] M1 commands (`keygen`, `config`, `version`) preserved
19. [x] Host `wg0` interface untouched
20. [x] Documentation accurately reflects implemented vs. planned state

---

## 13. Files Created and Modified

**Created:**
- `internal/agent/` (`agent.go`, `agent_test.go`, `executor.go`, `ipc.go`, `lifecycle.go`, `monitor.go`, `planner.go`, `reconcile.go`, `reconcile_linux_test.go`, `reconcile_test.go`, `recovery.go`, `state.go`, `status.go`)
- `internal/config/` (`config_test.go`, `decode.go`, `errors.go`, `types.go`, `validate.go`)
- `internal/wireguard/` (`backend.go`, `backend_linux.go`, `backend_linux_test.go`, `backend_stub.go`, `backend_test.go`, `errors.go`, `keyload.go`)
- `cmd/meshcore-agent/` (`main_test.go`, `service.go`)
- `deployments/systemd/meshcore-agent.service`
- `scripts/` (`install.sh`, `uninstall.sh`)
- `docs/architecture/` (`M2-AGENT-ARCHITECTURE.md`, `M2-AUTONOMOUS-AGENT.md`, `M2-RECONCILIATION-ENGINE.md`, `M2-WIREGUARD-BACKEND.md`, `decisions/ADR-0001..0003`)
- `docs/configuration/AGENT-CONFIGURATION.md`
- `docs/operations/` (`CONFIGURATION.md`, `INSTALLATION.md`, `TROUBLESHOOTING.md`)
- `docs/test-results/M2-IMPLEMENTATION-REPORT.md`
- `go.sum`

**Modified:**
- `cmd/meshcore-agent/main.go`, `go.mod`, `README.md`, `docs/ROADMAP.md` *(plus pre-existing `docs/test-results/M1-INTEGRATION-TEST.md`)*

---

## 14. Git Status

All M2 changes remain uncommitted and unpushed in the working tree for operator review (see `git status --short`).

---

## 15. Recommended Next Milestone

**M3 — Control Plane & Device Enrollment:**
1. Specify device identity, enrollment lifecycle, and revocation API contract.
2. Implement self-hosted control plane service and collision-safe private IPAM.
3. Add authenticated config synchronization client to `meshcore-agent` (with optional two-process privilege separation per ADR-0001).

