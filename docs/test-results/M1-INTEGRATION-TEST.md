# M1 Integration Test Report — Two-Node WireGuard Connectivity

- **Date:** 2026-12-06
- **Milestone:** M1 — WireGuard Foundation
- **Result:** **PASSED**
- **Repository:** `https://github.com/Tushar-CodeSpace/MeshCore`

> **Note on scope:** This test verifies manual two-node WireGuard tunnel setup using the M1 `meshcore-agent` CLI (`keygen` and `config`) and `wg-quick` over a local network. Control-plane coordination, automatic peer discovery, NAT traversal, relay fallback, and autonomous agent daemon functionality do **not** exist in M1.

---

## 1. Verified Environment

| Role | Hostname | LAN IP | WireGuard IP | Interface | UDP Port |
|---|---|---|---|---|---|
| Node A | `Nido-pc` | `192.168.5.104` | `10.90.0.1/24` | `wg0` | `51820` |
| Node B | `nido-NUC13ANHi5` | `192.168.5.249` | `10.90.0.2/24` | `wg0` | `51820` |

- **Tunnel subnet:** `10.90.0.0/24`
- **Transport:** Direct LAN UDP (`192.168.5.104:51820` <-> `192.168.5.249:51820`)

---

## 2. Topology

```text
Node A (Nido-pc)                              Node B (nido-NUC13ANHi5)
LAN: 192.168.5.104:51820  <-- WireGuard -->   LAN: 192.168.5.249:51820
wg0: 10.90.0.1/24             (wg0/UDP)       wg0: 10.90.0.2/24
AllowedIPs: 10.90.0.2/32                      AllowedIPs: 10.90.0.1/32
```

Each node generated its own WireGuard keypair locally; only public keys were exchanged between hosts. Private keys and generated `wg0.conf` files were kept local (`0600` permissions) and excluded from version control.

---

## 3. Commands Executed

### On both Node A and Node B

Build the M1 binary and generate local keypairs:

```bash
go build -o bin/meshcore-agent ./cmd/meshcore-agent
./bin/meshcore-agent keygen --out-dir "$HOME/.config/meshcore/keys"
cat "$HOME/.config/meshcore/keys/public.key"
```

### Node A (`Nido-pc`) configuration and activation

```bash
./bin/meshcore-agent config \
  --private-key-file "$HOME/.config/meshcore/keys/private.key" \
  --address 10.90.0.1/24 \
  --listen-port 51820 \
  --peer-public-key "<NODE_B_PUBLIC_KEY>" \
  --peer-endpoint 192.168.5.249:51820 \
  --allowed-ips 10.90.0.2/32 \
  --output "$HOME/wg0.conf"

sudo install -m 600 "$HOME/wg0.conf" /etc/wireguard/wg0.conf
sudo wg-quick up wg0
```

### Node B (`nido-NUC13ANHi5`) configuration and activation

```bash
./bin/meshcore-agent config \
  --private-key-file "$HOME/.config/meshcore/keys/private.key" \
  --address 10.90.0.2/24 \
  --listen-port 51820 \
  --peer-public-key "<NODE_A_PUBLIC_KEY>" \
  --peer-endpoint 192.168.5.104:51820 \
  --allowed-ips 10.90.0.1/32 \
  --output "$HOME/wg0.conf"

sudo install -m 600 "$HOME/wg0.conf" /etc/wireguard/wg0.conf
sudo wg-quick up wg0
```

---

## 4. Handshake Verification & Connectivity Evidence

### WireGuard handshake & transfer status

On both `Nido-pc` (Node A) and `nido-NUC13ANHi5` (Node B), `sudo wg show` confirmed:

- Active `wg0` interface listening on UDP port `51820`.
- Recent WireGuard handshakes established with the peer.
- Non-zero RX and TX transfer counters on both nodes.

### ICMP connectivity over the encrypted tunnel

**Node A (`Nido-pc`) -> Node B (`10.90.0.2`):**

```bash
ping -c 5 10.90.0.2
```

- **Packets transmitted:** 5
- **Packets received:** 5
- **Packet loss:** 0%
- **Average RTT:** 40.152 ms

**Node B (`nido-NUC13ANHi5`) -> Node A (`10.90.0.1`):**

```bash
ping -c 5 10.90.0.1
```

- **Packets transmitted:** 5
- **Packets received:** 5
- **Packet loss:** 0%
- **Average RTT:** 38.467 ms

---

## 5. Limitations & What Was Not Tested

- **Manual bootstrap only:** `meshcore-agent` generated keys and rendered `wg0.conf`; interface activation (`wg-quick up`) and peer public key exchange were performed manually.
- **No control plane or autonomous agent:** Device enrollment, authorization, revocation, address allocation, and automated config sync are planned for M2/M3 and do not exist yet.
- **LAN-only endpoint test:** Both hosts communicated over LAN (`192.168.5.0/24`); NAT traversal, dynamic endpoint discovery, and relay fallback (planned for M4) were not tested and do not exist yet.
- **No automated CI integration harness:** This verification was executed manually across two Ubuntu hosts.
