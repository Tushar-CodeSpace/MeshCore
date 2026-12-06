# Second-Machine Setup Guide (Ubuntu — Node B)

This guide gives the exact commands to set up a second Ubuntu Linux host (**Machine B / Node B**) and run the MeshCore M1 two-node WireGuard integration test with **Machine A / Node A**.

> **Security rule:** Never copy private keys (`private.key` or `wg0.conf`) between machines. Each machine must generate its own WireGuard keypair locally and share **only its public key**.

---

## 1. Install Git, Go, and WireGuard tools

Update apt and install `git`, `curl`, and `wireguard-tools`:

```bash
sudo apt update
sudo apt install -y git curl wireguard-tools
```

Check whether Go `1.23` or newer is installed (`go.mod` requires `go 1.23`):

```bash
go version
```

If `go` is missing or older than `1.23`, install Go `1.23.6` (adjust architecture if not `amd64`, e.g., `arm64`):

```bash
GO_VERSION=1.23.6
curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf /tmp/go.tar.gz
rm -f /tmp/go.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.bashrc
export PATH=$PATH:/usr/local/go/bin
go version
```

Verify WireGuard tools are available:

```bash
wg --version
```

---

## 2. Clone the GitHub repository

```bash
git clone https://github.com/Tushar-CodeSpace/MeshCore.git
cd MeshCore
```

---

## 3. Pull the latest changes

Whenever new commits are pushed to `main`, update your local checkout on Machine B with:

```bash
cd MeshCore
git pull --ff-only origin main
```

---

## 4. Run Go tests and vet

```bash
go vet ./...
go test -v ./...
```

---

## 5. Build the MeshCore agent

```bash
mkdir -p bin
go build -o bin/meshcore-agent ./cmd/meshcore-agent
./bin/meshcore-agent version
```

---

## 6. Generate Machine B's WireGuard key pair

Generate keys locally on Machine B (never transfer private keys from or to Machine A):

```bash
./bin/meshcore-agent keygen --out-dir "$HOME/.config/meshcore/keys"
```

Print Machine B's **public key** so you can give it to Machine A:

```bash
cat "$HOME/.config/meshcore/keys/public.key"
```

Verify permissions on the private key (`0600`):

```bash
ls -l "$HOME/.config/meshcore/keys"
```

---

## 7. Configure Machine B using Machine A's public key

Before running this step:
- Obtain **Machine A's public key** (`NODE_A_PUBLIC_KEY`) from Machine A's `public.key`.
- Obtain **Machine A's reachable IP/hostname** (`NODE_A_PUBLIC_IP`).
- Ensure Machine A is configured similarly with tunnel IP `10.90.0.1/24` and Machine B's public key (`NODE_B_PUBLIC_KEY`).

Replace `<NODE_A_PUBLIC_KEY>` and `<NODE_A_PUBLIC_IP>` below and generate Machine B's WireGuard config (`10.90.0.2/24`):

```bash
./bin/meshcore-agent config \
  --private-key-file "$HOME/.config/meshcore/keys/private.key" \
  --address 10.90.0.2/24 \
  --listen-port 51820 \
  --peer-public-key "<NODE_A_PUBLIC_KEY>" \
  --peer-endpoint "<NODE_A_PUBLIC_IP>:51820" \
  --allowed-ips 10.90.0.1/32 \
  --output "$HOME/wg0.conf"
```

Inspect the generated file locally (never paste its `PrivateKey` into logs, chat, or Git):

```bash
ls -l "$HOME/wg0.conf"
```

---

## 8. Perform the two-node WireGuard integration test

Ensure UDP port `51820` is open on both hosts/firewalls (for example, if using UFW on Ubuntu):

```bash
sudo ufw allow 51820/udp
```

Install the configuration with `0600` permissions and bring up the `wg0` interface on **both** Machine A and Machine B:

```bash
sudo install -m 600 "$HOME/wg0.conf" /etc/wireguard/wg0.conf
sudo wg-quick up wg0
```

Verify the interface and handshake status on Machine B:

```bash
sudo wg show
ip address show wg0
```

Test encrypted tunnel connectivity to Machine A (`10.90.0.1`):

```bash
ping -c 4 10.90.0.1
```

Confirm on `sudo wg show` that `latest handshake` is populated and `transfer` shows both received and sent bytes.

### Cleanup / Teardown

When finished testing, bring down the interface:

```bash
sudo wg-quick down wg0
```

Optionally remove the installed system config if this was a disposable test:

```bash
sudo rm -f /etc/wireguard/wg0.conf
```
