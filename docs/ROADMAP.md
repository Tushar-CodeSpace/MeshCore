# Roadmap

Roadmap items are goals, not delivery guarantees. Security and correctness take priority over feature count.

## M0 — Project foundation

- [x] Define project principles and Linux-first scope
- [x] Document initial architecture and threat-model assumptions
- [x] Add contribution, conduct, and security policies
- [x] Add complete AGPL-3.0-only license text and secret-excluding `.gitignore`
- [x] Publish repository to GitHub (`Tushar-CodeSpace/MeshCore`)
- [ ] Configure GitHub labels, initial issues, and branch protections

## M1 — WireGuard foundation

- [x] Implement M1 `meshcore-agent` CLI (`keygen`, `config`, `version`)
- [x] Implement WireGuard key generation and validated `0600` config rendering (`internal/wireguard`)
- [x] Add Go unit tests for config rendering, validation, and overwrite protection
- [x] Document reproducible two-node WireGuard lab (`docs/M1-WIREGUARD-FOUNDATION.md`) and second-machine setup (`docs/SECOND-MACHINE-SETUP.md`)
- [ ] Establish interface and address management boundaries (privileged helper vs daemon ADR)
- [x] Verify encrypted connectivity between two live Linux hosts ([M1 integration test report](test-results/M1-INTEGRATION-TEST.md))
- [ ] Add automated integration test instructions/harness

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
