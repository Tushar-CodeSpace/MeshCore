# Roadmap

Roadmap items are goals, not delivery guarantees. Security and correctness take priority over feature count.

## M0 — Project foundation

- [x] Define project principles and Linux-first scope
- [x] Document initial architecture and threat-model assumptions
- [x] Add contribution, conduct, and security policies
- [ ] Publish repository and configure labels/issues/branch protections

## M1 — WireGuard proof of concept

- [ ] Document reproducible two-node WireGuard lab
- [ ] Establish interface and address management boundaries
- [ ] Verify encrypted connectivity between two Linux hosts
- [ ] Add automated integration test instructions

## M2 — Control plane

- [ ] Define device identity and enrollment lifecycle
- [ ] Define control-plane API contract
- [ ] Implement authorization and device revocation
- [ ] Implement address allocation and peer configuration generation

## M3 — Linux agent

- [ ] Implement daemon lifecycle and configuration
- [ ] Apply peer configuration safely and idempotently
- [ ] Add health reporting and reconnect behavior
- [ ] Package systemd unit and Linux installation workflow

## M4 — Connectivity

- [ ] Peer endpoint discovery
- [ ] NAT traversal design and implementation
- [ ] Optional self-hosted relay fallback
- [ ] Connectivity diagnostics

## M5 — Management experience

- [ ] Web dashboard
- [ ] Device inventory and status
- [ ] Network and access policy management
- [ ] Audit events
