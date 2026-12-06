# Operations Configuration Guide

For complete schema rules, validation constraints, and error examples, see [docs/configuration/AGENT-CONFIGURATION.md](../configuration/AGENT-CONFIGURATION.md).

---

## Production / Daemon Paths

| Path | Owner | Mode | Purpose |
|---|---|---|---|
| `/etc/meshcore/agent.json` | `root:meshcore` | `0640` | Declarative agent JSON config (no private keys) |
| `/var/lib/meshcore/keys/private.key` | `meshcore:meshcore` | `0600` | Node WireGuard private key |
| `/var/lib/meshcore/keys/public.key` | `meshcore:meshcore` | `0644` | Node WireGuard public key |
| `/run/meshcore/agent.sock` | `meshcore:meshcore` | `0660` | Read-only status Unix socket |

---

## Reloading Configuration Without Dropping Tunnels

1. Edit `/etc/meshcore/agent.json`.
2. Validate before reloading:
   ```bash
   sudo /usr/local/bin/meshcore-agent validate --config /etc/meshcore/agent.json
   ```
3. Reload the running daemon:
   ```bash
   sudo systemctl reload meshcore-agent.service
   ```

If an invalid configuration is reloaded via `SIGHUP`, the agent rejects it, logs the validation error, sets `Health: degraded`, and continues operating with the last known-good configuration so active tunnels remain unaffected.

