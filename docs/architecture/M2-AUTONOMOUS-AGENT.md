# M2.5 / M2.6 — Autonomous Linux Agent

- **Packages:** `internal/agent` (`agent.go`, `lifecycle.go`, `monitor.go`, `recovery.go`, `status.go`, `ipc.go`), `cmd/meshcore-agent` (`main.go`, `service.go`)
- **Deployment:** `deployments/systemd/meshcore-agent.service`, `scripts/install.sh`, `scripts/uninstall.sh`

---

## 1. Daemon Lifecycle (`meshcore-agent run`)

1. Loads and strictly validates `/etc/meshcore/agent.json` (or `--config` override). Invalid startup config fails closed before touching any interface or socket.
2. Initializes `wireguard.NewLinuxBackend()` and structured `log/slog` logger (`debug|info|warn|error`).
3. Binds the read-only Unix domain socket at `/run/meshcore/agent.sock` (`0660`, `meshcore:meshcore`).
4. Runs initial reconciliation and signals systemd readiness (`READY=1` via `$NOTIFY_SOCKET`).
5. Enters the monitoring and periodic reconciliation loop (`reconcile_interval_seconds`, default `30s`).

### Signal Handling
- `SIGHUP`: Signals `RELOADING=1`, reloads and validates config. If invalid, logs error, sets `Health = degraded` with the reload error, and **preserves the last known-good configuration** without interrupting active tunnels. If valid, updates desired state and triggers immediate reconciliation.
- `SIGTERM` / `SIGINT`: Signals `STOPPING=1`, stops scheduling new reconciliation ticks, closes the Unix status socket and backend handles, and **intentionally preserves the active WireGuard interface (`mc0`)** so traffic is not dropped during agent restarts or upgrades.

---

## 2. Monitoring, Handshake Semantics, and Recovery

- **Handshake classification (`ClassifyPeerHandshake`):**
  - `never_connected`: `LastHandshake` is zero.
  - `active`: `age <= handshake_stale_seconds` (default `180s`).
  - `idle`: `handshake_stale_seconds < age <= 2 * handshake_stale_seconds`.
  - `stale`: `age > 2 * handshake_stale_seconds`.
  - Idle/stale handshakes are **never** treated as broken tunnels and never trigger interface or peer resets, because WireGuard handshakes occur lazily when packets flow.
- **Recovery (`Backoff`):**
  - Transient inspection/Netlink/backend failures trigger bounded exponential backoff with ±20% jitter (`1s` initial, `2x` multiplier, `60s` cap), resetting immediately on convergence.

---

## 3. systemd Hardening & Privilege Implications

`deployments/systemd/meshcore-agent.service` runs as non-root `meshcore:meshcore` with:
- `AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`, `NoNewPrivileges=true`
- `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true`
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`
- `UMask=0027`
- `StateDirectory=meshcore` (`0700`), `RuntimeDirectory=meshcore` (`0750`) — `/etc/meshcore` is intentionally left root-owned (`0750 root:meshcore`, `agent.json` `0640 root:meshcore`) and read-only under `ProtectSystem=strict` (not listed in `ConfigurationDirectory=`).

> **Important privilege note:** `CAP_NET_ADMIN` remains a powerful Linux capability even under an unprivileged UID (`meshcore`) — it permits creating/modifying network interfaces, addresses, and routing state in the host network namespace. MeshCore mitigates risk by validating all inputs strictly before Netlink calls, disabling shell execution, and isolating config ownership (`root:meshcore` `0640`).

---

## 4. Unix Socket Status IPC & Operational CLI

`/run/meshcore/agent.sock` serves read-only HTTP-over-Unix-socket `GET` endpoints (`/v1/status`, `/v1/interface`, `/v1/peers`) with `0660` permissions, 2s timeouts, 1 KiB request body limits, and zero secret exposure.

CLI commands in `meshcore-agent`:
- Preserved M1/M2.2: `keygen`, `config`, `validate`, `version`
- Added M2.5/M2.6: `run`, `status`, `interface status`, `peers list`, `service status`, `service install`, `service uninstall`

