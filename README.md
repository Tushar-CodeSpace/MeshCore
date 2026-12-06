# MeshCore

**Your network. Your infrastructure. Your control.**

MeshCore is a community-driven, self-hosted mesh networking project aiming to make secure private connectivity accessible without subscription fees or proprietary VPN infrastructure.

> **Project status: early development.** MeshCore is not production-ready. The initial milestone targets Linux and a two-node WireGuard proof of concept. Do not use it to protect production systems yet.

## Principles

- Free and open source, with no paid editions or subscription-gated features.
- Self-hostable control plane; no mandatory vendor-operated cloud service.
- Standard, audited cryptography and protocols; no custom cryptography.
- Least-privilege access, explicit authorization, and secure defaults.
- Interoperability and transparent documentation.
- Community governance and contributions.

## Planned architecture

- **Control plane:** coordinates device identity, authorization, address allocation, and peer configuration.
- **Linux agent:** manages the local WireGuard interface and synchronizes authorized peer state.
- **Data plane:** WireGuard encrypted tunnels between peers.
- **Relay (later milestone):** optional self-hosted relay for cases where direct connectivity cannot be established.

The control plane is not intended to proxy normal peer traffic. Direct peer connectivity is preferred; relay fallback is a later milestone.

## Initial scope

The first working release targets two Linux hosts and a self-hosted control plane. It will not initially include Windows/macOS clients, subnet routers, exit nodes, mobile clients, multi-region coordination, or a hosted service.

## Development status

| Milestone | Scope | Status |
|---|---|---|
| M0 | Repository, architecture, contribution and security baseline | In progress |
| M1 | Two Linux nodes connected with WireGuard | Planned |
| M2 | Control plane and device enrollment | Planned |
| M3 | Linux agent and configuration sync | Planned |
| M4 | Peer discovery, NAT traversal and relay fallback | Planned |
| M5 | Web dashboard and policy management | Planned |

See [the roadmap](docs/ROADMAP.md) and [architecture](docs/architecture/OVERVIEW.md).

## Quick start

There is no installable release yet. For now, follow the development setup once the first implementation lands.

### Requirements (planned)

- Linux kernel with WireGuard support
- Go toolchain (version will be pinned when M1 starts)
- `wireguard-tools`
- Root privileges for interface and route configuration

## Security

MeshCore is experimental. Do not expose its control API to the public internet or use it for sensitive production traffic until a security review and stable release are published. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md), follow the Code of Conduct, and open an issue before substantial changes.

## License

MeshCore is intended to be distributed under the GNU Affero General Public License v3.0 only (AGPL-3.0-only). See [LICENSE](LICENSE).
