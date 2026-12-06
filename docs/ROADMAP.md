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
- [x] Establish interface and address management boundaries ([ADR-0001: Agent Privilege Boundary](architecture/decisions/ADR-0001-agent-privilege-boundary.md))
- [x] Verify encrypted connectivity between two live Linux hosts ([M1 integration test report](test-results/M1-INTEGRATION-TEST.md))
- [ ] Add automated integration test instructions/harness

## M2 — Autonomous Linux agent

### M2.1 — Architecture & privilege-boundary design

- [x] Design autonomous Linux agent architecture ([M2-AGENT-ARCHITECTURE.md](architecture/M2-AGENT-ARCHITECTURE.md))
- [x] Record privilege boundary decision ([ADR-0001](architecture/decisions/ADR-0001-agent-privilege-boundary.md))
- [x] Record WireGuard management backend decision ([ADR-0002](architecture/decisions/ADR-0002-wireguard-management.md))
- [x] Record reconciliation & failure-recovery design ([ADR-0003](architecture/decisions/ADR-0003-agent-reconciliation.md))

### M2.2–M2.6 — Agent implementation

- [x] M2.2 — Implement versioned JSON configuration schema, strict validation, and `validate` CLI command ([AGENT-CONFIGURATION.md](configuration/AGENT-CONFIGURATION.md))
- [x] M2.3 — Implement `wireguard.Backend` abstraction and Linux Netlink backend (`internal/wireguard`, [M2-WIREGUARD-BACKEND.md](architecture/M2-WIREGUARD-BACKEND.md))
- [x] M2.4 — Implement differential reconciliation engine and failure recovery (`internal/agent`, [M2-RECONCILIATION-ENGINE.md](architecture/M2-RECONCILIATION-ENGINE.md))
- [x] M2.5 — Implement daemon lifecycle, Unix status IPC, and operational CLI subcommands (`cmd/meshcore-agent`, [M2-AUTONOMOUS-AGENT.md](architecture/M2-AUTONOMOUS-AGENT.md))
- [x] M2.6 — Package systemd unit, install/uninstall scripts, operations docs, and isolated network-namespace integration tests ([M2 implementation report](test-results/M2-IMPLEMENTATION-REPORT.md))

## M3 — Control plane & synchronization

- [ ] Define device identity and enrollment lifecycle
- [ ] Define control-plane API contract
- [ ] Implement authorization and device revocation
- [ ] Implement address allocation and peer configuration generation
- [ ] Connect Linux agent to control plane with health reporting and sync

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
