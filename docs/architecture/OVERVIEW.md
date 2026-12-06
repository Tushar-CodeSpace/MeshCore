# Architecture Overview

## Goals

MeshCore aims to coordinate secure, private connectivity among explicitly enrolled devices. The initial implementation is Linux-only and self-hosted.

## High-level components

```mermaid
flowchart TB
    Admin[Administrator] --> CP[Self-hosted Control Plane]
    CP <--> A1[Linux Agent A]
    CP <--> A2[Linux Agent B]
    A1 <-->|WireGuard encrypted tunnel| A2
    A1 -. optional future relay .-> R[Self-hosted Relay]
    A2 -. optional future relay .-> R
```

### Control plane

Responsible for enrollment, identity metadata, authorization, address allocation, configuration distribution, and audit events. It should not need access to device private keys and should not carry ordinary peer payload traffic.

### Linux agent

Runs with narrowly scoped privileges needed to configure WireGuard and routes. It obtains configuration from the control plane, validates it, and applies it idempotently. The agent must never disclose private keys.

### Data plane

WireGuard provides authenticated encryption between peers. MeshCore will orchestrate WireGuard rather than implement cryptography or a replacement tunnel protocol.

### Relay

A relay is a later optional component for networks where direct peer connectivity is unavailable. It should forward encrypted packets without terminating WireGuard encryption.

## Initial trust boundaries

- The administrator and control-plane operator are trusted to define device membership and policy.
- A registered device is not automatically trusted to access every other device; authorization is explicit.
- The network between devices and the control plane is untrusted.
- The control plane is not trusted with peer private keys.
- Agent input from the API is untrusted and must be validated before privileged operations.

## Non-goals for M0/M1

- Custom cryptographic protocol
- Public hosted coordination service
- Windows, macOS, Android, or iOS clients
- Exit nodes, subnet routers, DNS management, or SSO integration
- High availability or multi-region control plane

## Open design questions

1. Device enrollment: one-time auth key, administrator approval, or both?
2. Identity: local account store initially, with OIDC integration later?
3. Address allocation: IPv4-only for the first lab, or dual-stack from the beginning?
4. Linux privilege boundary: small privileged helper versus a daemon with restricted capabilities?
5. Relay protocol: adopt an existing compatible relay implementation or build a minimal interoperable component?
