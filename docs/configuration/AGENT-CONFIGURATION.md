# MeshCore Agent Configuration (Schema v1)

- **Default path:** `/etc/meshcore/agent.json`
- **Format:** Strict JSON (`encoding/json`, no unknown fields, no duplicate keys)
- **Schema version:** `1`
- **Status:** Implemented for validation in M2.2 (`internal/config`, `meshcore-agent validate`). Autonomous daemon execution (`run`) and WireGuard Netlink management are not implemented yet.

---

## 1. Configuration Schema

Top-level JSON object:

```json
{
  "version": 1,
  "node": {
    "name": "node-a"
  },
  "wireguard": {
    "interface": "mc0",
    "private_key_file": "/var/lib/meshcore/keys/private.key",
    "address": "10.90.0.1/24",
    "listen_port": 51820,
    "mtu": 1420,
    "peers": [
      {
        "name": "node-b",
        "public_key": "REPLACE_WITH_BASE64_PUBLIC_KEY=",
        "endpoint": "192.168.5.249:51820",
        "allowed_ips": [
          "10.90.0.2/32"
        ],
        "persistent_keepalive": 25
      }
    ]
  },
  "agent": {
    "reconcile_interval_seconds": 30,
    "handshake_stale_seconds": 180,
    "log_level": "info"
  }
}
```

---

## 2. Field Descriptions

### Top level
- `version` (`int`, **required**): Must be `1`.
- `node` (`object`, **required**): Local node identity metadata.
- `wireguard` (`object`, **required**): Local WireGuard interface and peer configuration.
- `agent` (`object`, *optional*): Operational daemon settings. Populated with safe defaults if omitted.

### `node`
- `node.name` (`string`, **required**): Node identifier (`1..64` chars, `[a-zA-Z0-9._-]`, must start and end with ASCII alphanumeric, no whitespace).

### `wireguard`
- `wireguard.interface` (`string`, *optional*, default `"mc0"`): Linux WireGuard interface name. Must be `1..15` ASCII characters (`IFNAMSIZ-1`), start with `[a-zA-Z0-9]`, and contain only `[a-zA-Z0-9_.-]`. Never defaults to `wg0`.
- `wireguard.private_key_file` (`string`, **required**): Path to the local WireGuard private key file (e.g. `/var/lib/meshcore/keys/private.key`). Must be a file path, never inline key material.
- `wireguard.address` (`string`, **required**): Local tunnel IPv4 or IPv6 CIDR (e.g., `10.90.0.1/24` or `fd00:90::1/64`). Must not be unspecified, multicast, `/0`, or an IPv4 network address when prefix `< 31`.
- `wireguard.listen_port` (`int`, **required**): WireGuard UDP listen port (`1..65535`).
- `wireguard.mtu` (`int`, *optional*): Optional interface MTU (`1280..65535`).
- `wireguard.peers` (`array`, *optional*): List of authorized WireGuard peers.

### `wireguard.peers[]`
- `name` (`string`, *optional*): Optional peer label (`1..64` chars, `[a-zA-Z0-9._-]`).
- `public_key` (`string`, **required**): Valid 32-byte standard base64 WireGuard public key (44 characters ending in `=`, non-zero). Must be unique across all peers.
- `endpoint` (`string`, *optional*): Reachable `host:port` (or `[ipv6]:port`) with port `1..65535` and a valid unicast IP or DNS hostname.
- `allowed_ips` (`[]string`, **required**, min 1): Canonical IPv4/IPv6 CIDRs (`10.90.0.2/32`, `fd00:90::2/128`) without stray host bits. Default routes (`0.0.0.0/0`, `::/0`) are rejected in M2. Cannot duplicate or overlap within a peer or across peers.
- `persistent_keepalive` (`int`, *optional*): Keepalive interval in seconds (`0..65535`).

### `agent` (optional operational settings)
- `reconcile_interval_seconds` (`int`, *optional*, default `30`): Range `5..3600`.
- `handshake_stale_seconds` (`int`, *optional*, default `180`): Range `30..86400`.
- `log_level` (`string`, *optional*, default `"info"`): One of `debug`, `info`, `warn`, `error`.

---

## 3. Valid Example (Minimal)

```json
{
  "version": 1,
  "node": {
    "name": "node-a"
  },
  "wireguard": {
    "private_key_file": "/var/lib/meshcore/keys/private.key",
    "address": "10.90.0.1/24",
    "listen_port": 51820
  }
}
```

When `wireguard.interface` and `agent` are omitted, `meshcore-agent validate` defaults the interface to `mc0`, `reconcile_interval_seconds` to `30`, `handshake_stale_seconds` to `180`, and `log_level` to `"info"`.

---

## 4. Invalid Examples

### Inline private key or unknown field
```json
{
  "version": 1,
  "node": { "name": "node-a" },
  "wireguard": {
    "private_key": "never-put-secrets-in-json",
    "private_key_file": "/var/lib/meshcore/keys/private.key",
    "address": "10.90.0.1/24",
    "listen_port": 51820
  }
}
```
Rejected: `decode configuration: json: unknown field "private_key"`.

### Default route in `allowed_ips`
```json
"allowed_ips": ["0.0.0.0/0"]
```
Rejected: `wireguard.peers[0].allowed_ips[0]: default route (0.0.0.0/0 or ::/0) is not permitted in M2`.

### Overlapping `allowed_ips` across peers
- Peer 0: `["10.90.0.0/24"]`
- Peer 1: `["10.90.0.2/32"]`

Rejected: `wireguard.peers[1].allowed_ips[0]: conflicts with wireguard.peers[0] allowed_ips (10.90.0.0/24)`.

### Non-canonical CIDR with host bits
```json
"allowed_ips": ["10.90.0.2/24"]
```
Rejected: `wireguard.peers[0].allowed_ips[0]: must be a canonical CIDR without host bits (expected 10.90.0.0/24)`.

### Duplicate JSON keys
```json
{
  "version": 1,
  "version": 1
}
```
Rejected: `version: duplicate JSON key`.

---

## 5. File Permissions & Private Key Handling

- **Configuration file (`/etc/meshcore/agent.json`):** Recommended `root:meshcore` ownership and mode `0640` (or `0600` for single-user testing). `LoadFile` refuses world-writable configuration files (`mode & 0002 != 0`) and files larger than 1 MiB.
- **Private key file (`/var/lib/meshcore/keys/private.key`):** Recommended `meshcore:meshcore` ownership and mode `0600` inside `/var/lib/meshcore/` (`0700`).
- **No secret material in JSON:** Private keys must never be stored in `agent.json`.
- **No secret reads during validation:** `config.LoadFile` and `config.Validate` **do not open or read** `wireguard.private_key_file`, and validation errors never echo raw key strings.

---

## 6. Validation Command

Validate an agent configuration file without starting a daemon or modifying network interfaces:

```bash
./bin/meshcore-agent validate --config ./agent.json
```

If `--config` is omitted, `meshcore-agent validate` defaults to `/etc/meshcore/agent.json`.

---

## 7. Current Limitations

- M2.2 implements schema decoding, strict validation, and `meshcore-agent validate` only.
- `meshcore-agent` does not yet run as an autonomous daemon, manage Netlink/WireGuard interfaces, or enforce `private.key` file permissions at runtime (planned for M2.3–M2.6).
- Default routes (`0.0.0.0/0`, `::/0`) and dynamic control-plane configuration sync are not supported in M2.2.

