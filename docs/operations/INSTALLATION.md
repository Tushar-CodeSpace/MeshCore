# Installation Guide — MeshCore M2 Linux Agent

> **Warning:** MeshCore M2 is early-stage software. Test on non-production Linux hosts first and verify configurations before enabling the systemd service.

---

## 1. Prerequisites

- Ubuntu / Debian Linux with WireGuard kernel support (Linux 5.6+) and `systemd`
- `git`, `wireguard-tools` (for M1 `keygen`), and Go `1.23+` (to build from source)

Install prerequisites on Ubuntu:

```bash
sudo apt update
sudo apt install -y git wireguard-tools
```

---

## 2. Build from Source

```bash
git clone https://github.com/Tushar-CodeSpace/MeshCore.git
cd MeshCore
go test -count=1 ./...
make build
```

---

## 3. Install Binary, User, Directories, and systemd Unit

Review [scripts/install.sh](../../scripts/install.sh) and [deployments/systemd/meshcore-agent.service](../../deployments/systemd/meshcore-agent.service), then run as root:

```bash
sudo ./scripts/install.sh
```

`install.sh` idempotently:
1. Creates the system user and group `meshcore:meshcore`.
2. Creates `/etc/meshcore` (`0750`, `root:meshcore`), `/var/lib/meshcore` (`0700`, `meshcore:meshcore`), `/var/lib/meshcore/keys` (`0700`, `meshcore:meshcore`), and `/run/meshcore` (`0750`, `meshcore:meshcore`).
3. Installs `./bin/meshcore-agent` to `/usr/local/bin/meshcore-agent` (`0755`).
4. Installs `deployments/systemd/meshcore-agent.service` to `/etc/systemd/system/meshcore-agent.service` (`0644`) and runs `systemctl daemon-reload`.
5. Validates `/etc/meshcore/agent.json` if it already exists. It does **not** start or enable the service automatically.

---

## 4. Generate Keys and Create Configuration

Generate local WireGuard keys owned by `meshcore`:

```bash
sudo -u meshcore /usr/local/bin/meshcore-agent keygen --out-dir /var/lib/meshcore/keys
sudo cat /var/lib/meshcore/keys/public.key
```

Create `/etc/meshcore/agent.json` (`0640`, `root:meshcore`) following [CONFIGURATION.md](CONFIGURATION.md), then validate before starting:

```bash
sudo /usr/local/bin/meshcore-agent validate --config /etc/meshcore/agent.json
```

---

## 5. Start and Inspect the Service

```bash
sudo systemctl enable --now meshcore-agent.service
sudo meshcore-agent service status
sudo meshcore-agent status
sudo meshcore-agent interface status
sudo meshcore-agent peers list
```

*(Note: Operators in the `meshcore` group or `root` can query `/run/meshcore/agent.sock`.)*

---

## 6. Uninstall

To stop the service and remove the installed binary and unit file while preserving `/etc/meshcore`, `/var/lib/meshcore`, and any active WireGuard interfaces:

```bash
sudo ./scripts/uninstall.sh
```

