# M1 — WireGuard Foundation

## Goal

Prove encrypted point-to-point connectivity between two Linux hosts using WireGuard. The M1 CLI generates keypairs and renders configuration files. It deliberately does not change interfaces, routes, firewall rules, or system services.

## Prerequisites

On both Ubuntu hosts:

```bash
sudo apt update
sudo apt install -y wireguard-tools
```

Build MeshCore:

```bash
go test ./...
go build -o bin/meshcore-agent ./cmd/meshcore-agent
```

## Example topology

- Node A tunnel address: `10.90.0.1/24`
- Node B tunnel address: `10.90.0.2/24`
- UDP listen port: `51820`
- Node A public/reachable endpoint: `NODE_A_PUBLIC_IP:51820`
- Node B public/reachable endpoint: `NODE_B_PUBLIC_IP:51820`

Use a private network range that does not overlap with either host's existing LAN, VPN, or container networks.

## 1. Generate keys locally

Run on each node; do not copy private keys between machines.

Node A:

```bash
./bin/meshcore-agent keygen --out-dir "$HOME/.config/meshcore/keys"
```

Node B:

```bash
./bin/meshcore-agent keygen --out-dir "$HOME/.config/meshcore/keys"
```

Exchange **public keys only** through a trusted channel. Never send private keys to the other node or commit them to Git.

## 2. Render configuration

Node A:

```bash
./bin/meshcore-agent config \
  --private-key-file "$HOME/.config/meshcore/keys/private.key" \
  --address 10.90.0.1/24 \
  --listen-port 51820 \
  --peer-public-key NODE_B_PUBLIC_KEY \
  --peer-endpoint NODE_B_PUBLIC_IP:51820 \
  --allowed-ips 10.90.0.2/32 \
  --output "$HOME/wg0.conf"
```

Node B:

```bash
./bin/meshcore-agent config \
  --private-key-file "$HOME/.config/meshcore/keys/private.key" \
  --address 10.90.0.2/24 \
  --listen-port 51820 \
  --peer-public-key NODE_A_PUBLIC_KEY \
  --peer-endpoint NODE_A_PUBLIC_IP:51820 \
  --allowed-ips 10.90.0.1/32 \
  --output "$HOME/wg0.conf"
```

The config files contain private keys. Keep them local and mode `0600`.

## 3. Review before activation

Inspect the generated config locally:

```bash
sudo install -m 600 "$HOME/wg0.conf" /etc/wireguard/wg0.conf
sudo wg-quick up wg0
```

Only run `wg-quick up` after confirming the addresses, peer public key, endpoint, and allowed IPs. This changes host networking. Ensure UDP `51820` is permitted by the relevant host/network firewalls. If a host is behind NAT, its router/firewall may need a UDP port-forward; automated NAT traversal is out of scope for M1.

Check:

```bash
sudo wg show
ip address show wg0
ping -c 4 10.90.0.2 # from Node A
```

Stop the interface:

```bash
sudo wg-quick down wg0
```

## Security boundaries and limitations

- This is an experimental bootstrap helper, not a production VPN manager.
- It does not authenticate device enrollment or distribute keys.
- It does not configure firewall policy or route arbitrary LAN traffic.
- It does not perform NAT traversal, relay, key rotation, or peer discovery.
- Never expose private keys in logs, issue reports, chat, or source control.
- Test on disposable/non-production hosts first and maintain console access before changing network configuration.
