# ADR-0003: Agent Reconciliation & Failure Recovery

- **Status:** Accepted (for M2 design)
- **Date:** 2026-12-06
- **Related:** [M2 Agent Architecture](../M2-AGENT-ARCHITECTURE.md), [ADR-0002: WireGuard Management Backend](ADR-0002-wireguard-management.md)

## Context

An autonomous MeshCore agent must keep the local WireGuard interface and peer set converged with desired configuration despite restarts, external interface edits, transient network drops, and malformed configuration reloads. Naive implementations that regenerate a full config file and restart the interface (`down`/`up`) break active TCP sessions, drop encrypted traffic across unrelated peers, and mask partial failures.

## Decision

Implement a **declarative, differential desired-state reconciliation engine** inside `internal/agent` that executes the following 6-step loop on startup, on `SIGHUP` config reload, and on a periodic reconciliation interval (default `30s`):

1. **Read & validate desired state:** Parse `/etc/meshcore/agent.json`, validate all fields strictly, and load the node's private key (`0600`) to derive its expected public key.
2. **Inspect actual kernel state:** Query the kernel via `wireguard.Backend` for link existence, `IFF_UP` flag, MTU, assigned IP addresses, WireGuard listen port, device public key, and current peer map (`PublicKey -> {Endpoint, AllowedIPs, PersistentKeepalive, LatestHandshake, RxBytes, TxBytes}`).
3. **Calculate minimal diff (`Plan`):**
   - Create link only if missing.
   - Update link MTU / set `UP` only if differing or down.
   - Add missing MeshCore IP addresses and remove stale addresses only within the managed interface scope.
   - Update WireGuard device `PrivateKey` / `ListenPort` only if differing.
   - Add newly desired peers, remove peers no longer in desired config, and update existing peers **only** when `AllowedIPs`, `Endpoint`, or `PersistentKeepalive` actually differs.
4. **Apply minimal operations:** Execute only the planned operations without resetting the interface or touching unchanged peers.
5. **Verify resulting state:** Re-inspect kernel state and confirm post-conditions match desired state.
6. **Retry safely on failure:** On any transient error, record degraded status and retry with exponential backoff + jitter (e.g., `1s` initial, `2x` multiplier, `60s` cap), resetting backoff once a cycle converges cleanly.

### Preserving Healthy Tunnels

- `wg-quick down`/`up` or interface deletion/recreation is **never** used for peer or endpoint updates.
- When Peer B is added, updated, or removed, Peer A's entry in the kernel WireGuard table is untouched, preserving Peer A's active Noise cryptographic session, handshake state, and in-flight packets.
- During daemon shutdown or restart (`SIGTERM`), the WireGuard interface is intentionally left `UP` and configured in the kernel; on startup, step 3 detects that existing peers already match and performs a no-op.

### Failure Recovery Policy

| Failure Scenario | Detection | Recovery Action | Tunnel Impact |
|---|---|---|---|
| **WireGuard interface missing** | Link lookup returns `NotFound` | Create WireGuard link, set MTU/UP, assign IP, configure device & peers | Restores full tunnel on next tick |
| **Interface unexpectedly down** | `IFF_UP` flag absent | Set link `UP` and verify addresses/routes without deleting WireGuard peer state | Minimal interruption; restores routing |
| **Peer handshake timeout** | `LatestHandshake` age > `handshake_stale_seconds` (e.g., 180s) or zero | **Do NOT delete or reset peer/interface.** WireGuard handshakes are lazy and only occur when packets or keepalives flow. Mark peer `stale` or `idle` in status/metrics; optionally re-resolve DNS endpoint on bounded cadence | Zero disruption to quiet or healthy peers |
| **Invalid configuration** | Schema/semantic validation fails | **On reload (`SIGHUP`):** reject new config, retain last-known-good desired state in memory, log error, set status `degraded`. **On cold start:** fail closed and exit non-zero | Healthy running tunnels stay up during bad reloads |
| **Network interruption** | Underlay carrier down or peer unreachable | Keep interface and peers configured; WireGuard resumes handshakes automatically when network returns. Do not escalate to interface resets | Zero churn; automatic recovery |
| **Daemon restart** | Process exits/restarts via systemd | Do not tear down `mc0`/`wg0` on `SIGTERM`; on restart, diff detects existing state matches desired config | Zero packet drop across agent restarts |
| **Partial config application** | One step succeeds (e.g., link created) and later step fails (e.g., peer apply error) | Record per-step failure in runtime status, persist `degraded` state, and re-run full idempotent diff on backoff schedule until all steps converge | Successfully applied parts remain; missing parts converge on retry |

## Alternatives Considered

1. **Full replace / `wg-quick` reload on every change**
   - *Rejected:* Drops all active connections across all peers whenever one peer changes or the daemon restarts.
2. **Event-only reconfiguration (only react to `SIGHUP`, no periodic inspect)**
   - *Rejected:* Fails to detect or heal external drift (e.g., accidental `ip link set down`, interface deletion, or transient partial apply failure).
3. **Treating stale WireGuard handshakes as broken tunnels and resetting peers**
   - *Rejected:* WireGuard intentionally does not send periodic handshakes over idle tunnels without traffic (or when `PersistentKeepalive` is unset/filtered). Resetting peers on handshake age causes false-positive outages and packet drops.

## Advantages

- Healthy tunnels remain uninterrupted during peer additions/removals, daemon restarts, and invalid configuration reloads.
- Self-heals external interface drift and partial configuration failures automatically.
- Clear observability distinguishes `active`, `idle`, `stale`, and `never_connected` peers without destructive churn.

## Disadvantages

- More complex than a one-shot config renderer (requires kernel state inspection, set-diffing, and backoff state management).
- Requires careful ownership boundaries for interface IP addresses so unrelated host routes are never accidentally removed.

## Security Implications

- Fail-closed validation prevents malformed or untrusted configuration updates from clearing valid firewall/peer isolation or injecting invalid `AllowedIPs`.
- Retaining last-known-good state on bad reload prevents accidental availability loss, while explicitly logging the rejected reload ensures operators notice configuration errors immediately.
- Removing peers absent from desired config enforces revocation promptly on the next reconciliation cycle.

## Consequences

- `internal/agent` must implement a pure, unit-testable `CalculatePlan(desired, actual)` function separate from kernel side effects.
- Status reporting (`/run/meshcore/agent.sock`) must expose both overall convergence state and per-peer liveness without exposing private keys.

## Unresolved Questions

- When a peer is removed from `agent.json` while `meshcore-agent` is offline, on restart the diff will remove any unrecognized WireGuard peer on the managed interface. Should M2 support an "unmanaged peer protection" check or require exclusive ownership of the managed interface (`mc0`)?
- What exact `handshake_stale_seconds` threshold and `PersistentKeepalive` defaults best balance NAT traversal with battery/idle bandwidth?

