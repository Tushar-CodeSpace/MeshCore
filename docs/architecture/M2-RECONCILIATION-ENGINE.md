# M2.4 — Reconciliation Engine

- **Package:** `internal/agent` (`state.go`, `planner.go`, `executor.go`, `reconcile.go`)
- **Related ADR:** [ADR-0003: Agent Reconciliation & Failure Recovery](decisions/ADR-0003-agent-reconciliation.md)

---

## 1. Desired vs. Actual State

### Desired State (`DesiredState`)
Constructed from a validated `config.Config` via `NewDesiredState`:
- `NodeName`, `Interface` (default `mc0`), `Addresses` (`[]netip.Prefix`), `MTU`, `ListenPort`, `PrivateKeyFile` (path only; private key bytes are never stored), and `Peers` (`[]DesiredPeer`).
- Peers are canonically sorted by `PublicKey`, and each peer's `AllowedIPs` are masked and sorted so ordering differences in JSON never trigger spurious updates.

### Actual State (`ActualState`)
Inspected from `wireguard.Backend` (`InspectInterface` and `ListPeers`):
- Link existence, `wireguard` link type, `meshcore:` ownership alias, `UP` status, MTU, assigned IPv4/IPv6 addresses, listen port, device public key, and live peers (endpoint, canonical AllowedIPs, keepalive, latest handshake, RX/TX bytes).

---

## 2. Reconciliation Pipeline

```text
config.LoadFile -> config.Validate -> NewDesiredState
        |
        v
Reconciler.Inspect (Interface + Peers)
        |
        v
BuildPlan (Calculate minimal diff; verify ownership)
        |
        +--> Plan.IsNoOp() == true  --> Converged (no mutations)
        |
        +--> Plan.IsNoOp() == false --> Executor.Apply -> Reconciler.Inspect -> Verify IsNoOp()
```

### Idempotency & Tunnel Preservation
- Repeated reconciliation on converged state executes zero mutating Netlink/WireGuard calls.
- Unchanged peers are tracked in `Plan.PreservedPeers` and are never modified.
- `ApplyPeers` sets `ReplacePeers: false`, updating only changed peers without resetting the interface or active Noise cryptographic sessions.
- **Peer deletion policy:** Peers found on the interface that are absent from `agent.json` are recorded in `Plan.UnknownPeers` and logged as a warning, but are **never automatically deleted** in M2 (`removeKeys` is always `nil`).

---

## 3. Partial Failure & Ownership Safety

- Before mutating an existing interface, `BuildPlan` and `LinuxBackend` verify `IsWireGuard == true` and `Managed == true` (`meshcore:` alias), refusing to touch `wg0`, `tailscale0`, or externally created interfaces.
- `Executor.Apply` records step-level `ApplyResult` flags (`InterfaceCreated`, `MTUUpdated`, `AddressesAssigned`, `DeviceConfigured`, `InterfaceActivated`, `PeersApplied`).
- If any step fails, the error is surfaced and the next reconciliation cycle calculates only the remaining diff until converged.

