# ADR 0001: Use WireGuard for the encrypted data plane

- Status: Accepted
- Date: 2026-12-06

## Context

MeshCore needs secure device-to-device tunnels. Implementing cryptographic protocols would create unnecessary security risk and maintenance burden.

## Decision

Use WireGuard as the data-plane tunnel protocol. MeshCore will manage peer lifecycle and configuration but will not implement custom cryptography.

## Consequences

- Leverages a widely deployed, modern VPN protocol.
- Linux kernel support and `wireguard-tools` simplify the first milestone.
- MeshCore must correctly manage keys, peer configuration, routes, and lifecycle.
- WireGuard alone does not provide control-plane identity, enrollment, NAT traversal, or authorization policy.
