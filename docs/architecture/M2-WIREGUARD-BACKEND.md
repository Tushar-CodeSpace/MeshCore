# M2.3 — WireGuard Backend Implementation

- **Package:** `internal/wireguard`
- **Target interface:** `mc0` (default; `wg0` is reserved and never automatically managed)
- **Status:** Implemented (`backend.go`, `backend_linux.go`, `backend_stub.go`, `keyload.go`, `errors.go`)
- **Related ADRs:** [ADR-0001: Agent Privilege Boundary](decisions/ADR-0001-agent-privilege-boundary.md), [ADR-0002: WireGuard Management Backend](decisions/ADR-0002-wireguard-management.md)

---

## 1. Backend Abstraction

`internal/wireguard/backend.go` defines a small, testable `Backend` interface decoupled from CLI flags and JSON config loading:

- `InspectInterface(ctx, iface) (InterfaceState, error)`
- `CreateInterface(ctx, iface, mtu) error`
- `AssignAddresses(ctx, iface, addrs) error`
- `SetInterfaceUp(ctx, iface) error`
- `ConfigureDevice(ctx, iface, cfg) error`
- `ApplyPeers(ctx, iface, peers, removeKeys) error`
- `ListPeers(ctx, iface) ([]PeerState, error)`
- `DeleteInterface(ctx, iface, opts) error`
- `Close() error`

Typed, secret-free errors (`internal/wireguard/errors.go`) wrap failures with sentinel categories (`ErrInterfaceNotFound`, `ErrInterfaceAlreadyExists`, `ErrInterfaceNotWireGuard`, `ErrOwnershipMismatch`, `ErrInvalidInterfaceName`, `ErrPermissionDenied`, `ErrInvalidKey`, `ErrInvalidPeerConfig`, `ErrNetlink`, `ErrWireGuardConfig`, `ErrUnsupportedPlatform`) via `BackendError`.

---

## 2. Linux Implementation

`internal/wireguard/backend_linux.go` (`//go:build linux`) implements `Backend` directly against Linux kernel Netlink interfaces with zero `os/exec` or shell calls:

- **Link, MTU, UP state, and IP addresses:** Managed via `github.com/vishvananda/netlink` (`rtnetlink`). Addresses are added idempotently using `net/netip.Prefix` converted to `*net.IPNet` without flushing unrelated state.
- **WireGuard device & peer management:** Managed via `golang.zx2c4.com/wireguard/wgctrl` (`genetlink`), keeping private keys in memory and updating peers incrementally.
- **Non-Linux stub:** `internal/wireguard/backend_stub.go` (`//go:build !linux`) returns `ErrUnsupportedPlatform` so non-Linux builds/checks succeed cleanly.

---

## 3. Dependency Choices

Only two direct dependencies were added to `go.mod`:

1. **`golang.zx2c4.com/wireguard/wgctrl` (`v0.0.0-20241231184526-a9ab2273dd10`)**
   - Canonical WireGuard Go library maintained by the WireGuard project.
   - Communicates directly over Linux WireGuard Generic Netlink (`genetlink`), eliminating `wg` subprocess spawning, TSV output parsing, and temporary key files.
   - Also provides `wgtypes.ParseKey` and `wgtypes.Key` for WireGuard key validation.
2. **`github.com/vishvananda/netlink` (`v1.3.1`)**
   - `wgctrl-go` manages WireGuard cryptographic/peer state only; it does not create Linux network interfaces, set `IFLA_IFALIAS` / MTU / `IFF_UP`, or assign IPv4/IPv6 addresses.
   - `vishvananda/netlink` provides mature `rtnetlink` wrappers for link creation, alias tagging, address inspection/assignment, and safe teardown without invoking `ip`.

---

## 4. Private Key Handling

Implemented in `internal/wireguard/keyload.go`:

- **Explicit loading only:** Private keys are read only when `LoadPrivateKey(path)` is explicitly called (never during `config.Validate` or package init).
- **File & permission checks:** Uses `os.Lstat` and `os.OpenFile` with `syscall.O_NOFOLLOW` to reject symlinks, non-regular files, and files with permissions looser than `0600` (`perm & 0177 != 0`).
- **Key validation:** Parses with `wgtypes.ParseKey` and rejects empty, multi-line, invalid base64, or all-zero keys.
- **Redaction guarantees:** `PrivateKey` implements `fmt.Stringer`, `fmt.GoStringer`, `encoding.TextMarshaler`, and `slog.LogValuer` returning `"[REDACTED]"`. Returned errors never echo key bytes or raw invalid key strings.

---

## 5. Interface Ownership Safety

Critical safeguards enforced before every Netlink or `wgctrl` operation:

1. **Interface name validation:** `ValidateInterfaceName` enforces `1..15` ASCII characters (`IFNAMSIZ-1`), alphanumeric start, `[a-zA-Z0-9_.-]`, and explicitly rejects `wg0` (`ErrOwnershipMismatch`) so manual `wg0` setups are never modified automatically.
2. **Ownership tagging (`IFLA_IFALIAS`):** `CreateInterface` refuses to overwrite any existing interface (`ErrInterfaceAlreadyExists`) and tags newly created interfaces with `DefaultManagedAlias` (`"meshcore:managed"`).
3. **Ownership verification on mutation:** `requireOwnedWireGuardLink` checks `link.Type() == "wireguard"` (`ErrInterfaceNotWireGuard`) and verifies `IFLA_IFALIAS` starts with `"meshcore:"` (`ErrOwnershipMismatch`) before assigning addresses, bringing the link up, configuring the device, applying/listing peers, or deleting the interface.
4. **Explicit deletion guard:** `DeleteInterface` refuses to delete any interface unless `DeleteOptions{Authorized: true}` is passed and ownership is verified.
5. **No side effects on init:** Package initialization never creates, modifies, activates, or tears down interfaces.

---

## 6. Peer Configuration Behavior (`AllowedIPs` vs. Linux Routes)

`ToWireGuardPeerConfigs` and `ApplyPeers` convert validated `PeerSpec` entries into `wgtypes.PeerConfig`:

- Sets `ReplacePeers: false` on `wgtypes.Config` so adding, updating, or removing one peer **never** resets the WireGuard interface or interrupts unrelated healthy peers.
- Sets `ReplaceAllowedIPs: true` per updated peer, resolves `host:port` endpoints to `*net.UDPAddr`, and rejects default routes (`0.0.0.0/0`, `::/0`).
- **WireGuard `AllowedIPs` vs. Linux routing tables:** WireGuard `AllowedIPs` configures *cryptokey routing* inside the kernel WireGuard module (mapping tunnel source/destination IPs to peer public keys). Unlike `wg-quick`, M2.3 `ApplyPeers` does **not** automatically insert Linux kernel routing-table entries (`ip route`) beyond the connected subnet route created by the kernel when `AssignAddresses` assigns an interface IP/prefix (e.g., `10.90.0.1/24` creates a direct connected route for `10.90.0.0/24`). Explicit non-subnet route management and firewall policy are out of scope for M2.3.

---

## 7. Test Strategy

- **Unit tests (`internal/wireguard/backend_test.go`):**
  - `ValidateInterfaceName` boundary and reserved-name (`wg0`) tests.
  - `LoadPrivateKey` security tests (redaction in `fmt`/`slog`/`MarshalText`, symlink rejection, `0640` rejection, directory rejection, all-zero rejection, zero secret leakage in errors).
  - `ToWireGuardPeerConfigs` conversion and default-route rejection tests.
  - Mocked `Backend` (`mockBackend`) tests for lifecycle, ownership safeguards, selective peer updates/removals, and unauthorized delete rejection.
- **Isolated Linux integration tests (`internal/wireguard/backend_linux_test.go`):**
  - Runs in an isolated child user+network namespace (`CLONE_NEWUSER | CLONE_NEWNET`) using interface `mc-test0` — never touches host `wg0`, `mc0`, or host routes.
  - Verifies real kernel WireGuard creation, address assignment (`10.99.0.1/24`, `fd00:99::1/64`), link activation, device key/port config, incremental peer add/update/remove without interface reset, unmanaged interface refusal (`ErrOwnershipMismatch`), non-WireGuard refusal (`ErrInterfaceNotWireGuard`), and authorized deletion.
  - Skips cleanly if namespaces are unavailable in restricted environments.

---

## 8. Limitations (M2.3)

- Backend methods are not yet wired into `cmd/meshcore-agent` CLI or an autonomous daemon/reconciliation loop (planned for M2.4–M2.5).
- No automatic Linux routing-table manipulation outside connected interface subnet routes; no firewall rules or NAT traversal.
- Non-Linux targets compile via `backend_stub.go` and return `ErrUnsupportedPlatform` at runtime.

