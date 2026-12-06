# Initial GitHub Issues

Create these as GitHub issues after the repository is created. Suggested labels are included; create the labels first or omit labels during issue creation.

## M1 — Document a reproducible two-node WireGuard lab

Labels: `milestone:m1`, `documentation`, `good first issue`

**Goal:** Document a safe, repeatable lab connecting two Linux hosts using WireGuard.

**Acceptance criteria:**
- Requirements and kernel support are documented.
- Key generation uses local private keys and does not expose them.
- Address plan and peer configuration are documented.
- Connectivity is verified with ping and `wg show`.
- Cleanup and troubleshooting steps are included.
- Lab explicitly warns against copying example private keys into production.

## M1 — Define Linux agent privilege boundary

Labels: `milestone:m1`, `security`, `architecture`

**Goal:** Decide how the unprivileged agent process requests WireGuard and route changes.

**Acceptance criteria:**
- Compare restricted capabilities, privileged helper, and root daemon options.
- Document the minimum required privileges.
- Define validation and audit requirements for privileged operations.
- Record the decision as an ADR.

## M1 — Define peer configuration model

Labels: `milestone:m1`, `architecture`

**Goal:** Define the internal data model for local interface settings and authorized WireGuard peers.

**Acceptance criteria:**
- Interface and peer fields are specified.
- Private keys are explicitly excluded from control-plane payloads and logs.
- Configuration is versioned and validated.
- Invalid or stale configuration behavior is documented.

## M2 — Specify device enrollment and revocation API

Labels: `milestone:m2`, `api`, `security`

**Goal:** Design authenticated device enrollment, administrator approval, and revocation.

**Acceptance criteria:**
- Enrollment lifecycle and trust boundaries are documented.
- Credentials are scoped, expiring, and revocable.
- Device identity is bound to a public key.
- Unauthorized enrollment and replay cases are covered by tests.

## M2 — Define private IP address allocation

Labels: `milestone:m2`, `networking`

**Goal:** Specify collision-safe address allocation for a tailnet.

**Acceptance criteria:**
- Initial address ranges are documented.
- Allocation is transactional and unique within a network.
- Device removal and address reuse behavior are specified.
- IPv4/IPv6 scope is decided and recorded.

## M3 — Implement Linux agent service skeleton

Labels: `milestone:m3`, `agent`, `good first issue`

**Goal:** Implement a systemd-managed agent skeleton with structured logging and validated configuration.

**Acceptance criteria:**
- Starts and stops cleanly.
- Supports foreground development mode.
- Does not log secrets.
- Includes unit tests and a systemd unit example.

## M4 — Research NAT traversal and relay options

Labels: `milestone:m4`, `research`, `networking`

**Goal:** Compare direct connectivity strategies and self-hosted relay designs.

**Acceptance criteria:**
- Document NAT scenarios and limitations.
- Compare existing interoperable solutions before implementing a new relay.
- Relay design preserves end-to-end WireGuard encryption.
- Operational costs and bandwidth requirements are documented.
