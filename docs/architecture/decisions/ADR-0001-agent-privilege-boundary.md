# ADR-0001: Agent Privilege Boundary

- **Status:** Accepted (for M2 design; subject to review before M3 control-plane API integration)
- **Date:** 2026-12-06
- **Related:** [M2 Agent Architecture](../M2-AGENT-ARCHITECTURE.md), [Initial Threat Model](../THREAT_MODEL.md)

## Context

An autonomous MeshCore Linux agent must create and configure WireGuard network interfaces, assign IP addresses and routes, read the node's WireGuard private key, and expose local status to operators. In M1, privileged interface activation is performed manually by an administrator using `sudo wg-quick up`.

For M2, we need a privilege model that enables autonomous reconciliation while upholding least privilege and preventing local or configuration-driven privilege escalation.

## Decision

Run `meshcore-agent run` as a dedicated, unprivileged Linux system user (`meshcore:meshcore`) granted **only** the `CAP_NET_ADMIN` capability via systemd (`AmbientCapabilities=CAP_NET_ADMIN`, `CapabilityBoundingSet=CAP_NET_ADMIN`) alongside strict systemd sandboxing (`NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`).

Additionally enforce defense-in-depth inside the agent:
1. **Zero shell execution:** Never invoke `/bin/sh`, `bash`, or `wg-quick`. Kernel configuration uses pure-Go Netlink calls ([ADR-0002](ADR-0002-wireguard-management.md)).
2. **Strict input validation before kernel calls:**
   - Interface names: must match `^[a-zA-Z0-9_.-]{1,15}$`, cannot be `.` or `..`, and must match an allowed prefix/explicitly configured interface name.
   - IP addresses and `AllowedIPs`: parsed and normalized via Go `net/netip` (`netip.Prefix`, `netip.Addr`). Default routes (`0.0.0.0/0`, `::/0`) are rejected unless explicitly allowed by a dedicated opt-in flag in future exit-node milestones.
   - Ports: `1..65535`.
   - WireGuard keys: decoded as 32-byte base64 WireGuard keys before being passed to Netlink.
3. **Private key & runtime file protection:**
   - `/var/lib/meshcore/` owned by `meshcore:meshcore`, mode `0700`.
   - `/var/lib/meshcore/keys/private.key` owned by `meshcore:meshcore`, mode `0600`; agent refuses to load a key file that is group/world-readable or writable.
   - `/etc/meshcore/agent.json` owned by `root:meshcore`, mode `0640` (daemon has read-only access to its config; cannot rewrite its own trust configuration).
   - `/run/meshcore/agent.sock` owned by `meshcore:meshcore`, mode `0660`, serving read-only status only.

## Alternatives Considered

1. **Run the entire daemon as `root` (`UID 0`)**
   - *Rejected:* Grants unrestricted access to the entire host filesystem, all processes, and kernel interfaces. Any future parser, logging, or API bug would immediately yield full root compromise.
2. **Unprivileged daemon (`UID != 0`, no capabilities) + separate `CAP_NET_ADMIN` helper binary (or `sudo` wrapper)**
   - *Deferred to M3 evaluation:* Splitting into two binaries connected by an authenticated Unix IPC protocol adds complexity (protocol versioning, helper lifecycle, IPC authorization, and packaging two binaries) without strong benefit in M2 while configuration is strictly local (`/etc/meshcore/agent.json`). The internal `wireguard.Backend` boundary keeps this split straightforward if M3 remote control-plane parsing warrants two-process isolation.
3. **Setuid root helper or passwordless `sudo` rules for `wg` / `ip`**
   - *Rejected:* Setuid binaries and `sudoers` rules expand local attack surface, complicate argument sanitization, and break systemd `NoNewPrivileges=true` hardening.

## Advantages

- Eliminates full `root` (`UID 0`) execution while retaining all kernel permissions needed to create WireGuard links, assign addresses/routes, and configure WireGuard peers.
- Compatible with `NoNewPrivileges=true` and `ProtectSystem=strict` in systemd.
- Prevents the daemon from reading arbitrary host secrets or modifying `/etc/meshcore/agent.json`.
- Eliminates shell command injection entirely because no shell or external CLI tools are executed in the reconciliation path.

## Disadvantages

- `CAP_NET_ADMIN` still permits modifying host network namespaces, interfaces, and routes within the host network namespace; strict validation inside the agent remains essential.
- Requires systemd (or Linux file capabilities `setcap cap_net_admin+ep`) rather than working identically on non-systemd minimal containers without capability setup.
- Future M3 remote control-plane HTTP/TLS clients running inside the same process will share `CAP_NET_ADMIN` unless separated later.

## Security Implications

- A compromise of the `meshcore-agent` process cannot access `/etc/shadow`, SSH host keys, or other users' files, and cannot escalate to UID 0.
- A compromised `meshcore` process **could** still manipulate network interfaces/routes and access `/var/lib/meshcore/keys/private.key`, making strict config validation, `DisallowUnknownFields`, and M3 privilege-separation review critical.
- Operators running `meshcore-agent status` only read `/run/meshcore/agent.sock` and need no network capabilities.

## Consequences

- M2 packaging must create the `meshcore` system user/group and set directory ownership (`0700` on `/var/lib/meshcore`, `0640` `root:meshcore` on `/etc/meshcore/agent.json`).
- All configuration fields must pass strict type and semantic validation before reaching `wireguard.Backend`.

## Unresolved Questions

- Should M3 split untrusted remote control-plane network parsing into a zero-capability process communicating over a Unix socket with a `CAP_NET_ADMIN` helper?
- Should the agent refuse to start if `private.key` permissions are looser than `0600`, or attempt `chmod 0600` first? (Current design preference: fail closed and require `0600`.)

