# ADR-0002: WireGuard Management Backend

- **Status:** Accepted (for M2 implementation; dependency additions deferred to M2.3)
- **Date:** 2026-12-06
- **Related:** [M2 Agent Architecture](../M2-AGENT-ARCHITECTURE.md), [ADR-0001: Agent Privilege Boundary](ADR-0001-agent-privilege-boundary.md)

## Context

In M1, `meshcore-agent` calls `wg genkey` / `wg pubkey` via `os/exec` and writes a static `wg0.conf` file that the operator manually applies using `wg-quick`. For an autonomous M2 daemon that reconciles interface state, IP addresses, and peer configurations continuously without dropping healthy tunnels, we must select a reliable, secure, and maintainable Linux WireGuard management mechanism.

## Decision

Define an internal Go `wireguard.Backend` interface in `internal/wireguard` and implement it for Linux using **pure-Go Netlink libraries**:

- **`wgctrl-go` (`golang.zx2c4.com/wireguard/wgctrl`)** via WireGuard Generic Netlink (`genetlink`) for inspecting and configuring WireGuard devices, listen ports, private keys, and individual peers.
- **A Linux Netlink (`rtnetlink`) library** (such as `github.com/vishvananda/netlink`) for link lifecycle (`wireguard` interface creation, MTU, UP/DOWN), IP address assignment, and route management.

`wg-quick` will **not** be used by the autonomous daemon. Shell invocation (`sh -c`) is prohibited. Existing M1 `keygen` and `config` CLI helpers remain intact for manual bootstrap compatibility.

*(Note: Adding these Go module dependencies to `go.mod` is deferred until M2 implementation begins and is subject to dependency review.)*

## Alternatives Considered

1. **Shelling out to `wg` and `ip` commands (`os/exec` without a shell)**
   - *Rejected as primary backend:* Requires `wireguard-tools` and `iproute2` binaries in `$PATH` at runtime, requires parsing CLI text/TSV output (`wg show dump`), cannot pass a WireGuard private key to `wg set` without writing a temporary key file or managing pipes, and incurs process-spawn overhead on every reconciliation cycle. Could still serve as an optional fallback adapter behind `wireguard.Backend` if ever needed.
2. **Integrating `wg-quick` (`wg-quick up` / `wg-quick down` / `wg-quick strip`)**
   - *Rejected:* `wg-quick` is a shell script intended for one-shot static configs. Updating configuration with `wg-quick` requires tearing down and recreating the interface (dropping all active tunnels), writes plaintext private keys into `/etc/wireguard/*.conf`, and mutates global DNS and firewall rules outside MeshCore's control.
3. **Hand-rolled raw Netlink (`syscall` / custom `genetlink` & `rtnetlink` packets)**
   - *Rejected:* Re-implementing Linux `rtnetlink` and WireGuard `genetlink` attribute encoding/decoding from scratch creates high maintenance burden and correctness risk when `wgctrl-go` is the canonical Go WireGuard library maintained by the WireGuard project.

## Advantages

- **Zero shell/subprocess injection surface:** Configuration happens directly via typed Go structs over Netlink sockets.
- **In-memory private key handling:** Private keys are read once from `/var/lib/meshcore/keys/private.key` (`0600`) and passed directly to kernel Netlink in memory—never passed via CLI arguments, environment variables, or temporary config files.
- **Non-disruptive differential peer updates:** `wgctrl-go` supports updating or removing individual peers without resetting the WireGuard interface or disrupting other healthy peers.
- **Clean testability:** An internal `wireguard.Backend` interface enables fast, deterministic mocked unit tests without root privileges or kernel side effects.

## Disadvantages

- Introduces external Go dependencies (`wgctrl-go` and a `netlink` library) when M2 implementation starts, expanding supply-chain review scope.
- `wgctrl-go` manages WireGuard protocol attributes only; link creation, MTU, and IP addresses require a companion `rtnetlink` library.
- Ties the runtime backend to Linux Netlink (acceptable under [ADR 0002 (M0): Linux-first](../../adr/0002-linux-first.md)).

## Security Implications

- Eliminates command injection and argument-smuggling vulnerabilities associated with `os/exec` wrappers.
- Avoids writing rendered `wg0.conf` files containing `PrivateKey` to `/etc/wireguard/` during normal daemon operation.
- All external dependencies added in M2.3 must be pinned via `go.sum`, audited, and kept minimal.

## Consequences

- `internal/wireguard` will expose a backend-agnostic Go interface (`Manager` / `Backend`) separating reconciliation logic from Linux Netlink calls.
- M1 `meshcore-agent keygen` and `meshcore-agent config` remain preserved; M2 key generation can optionally migrate to `wgtypes.GeneratePrivateKey()` in pure Go (no `wg` binary required) in a future non-breaking improvement.

## Unresolved Questions

- Should M2.3 adopt `github.com/vishvananda/netlink` (feature-complete, widely used) or `github.com/mdlayher/netlink` + minimal `rtnetlink` (smaller surface, matching `wgctrl-go`'s underlying netlink stack)?
- Should M2 `meshcore-agent keygen` retain `wg genkey` or switch to `wgtypes.GeneratePrivateKey()` (using `crypto/rand` + Curve25519 clamping) so `wireguard-tools` becomes optional at runtime?

