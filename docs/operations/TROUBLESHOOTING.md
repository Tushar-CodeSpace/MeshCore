# Troubleshooting Guide

## 1. `status` reports `meshcore-agent daemon is not running`
- Verify the service state:
  ```bash
  sudo systemctl status meshcore-agent.service
  sudo journalctl -u meshcore-agent.service -n 50 --no-pager
  ```
- Confirm `/run/meshcore/agent.sock` exists and your user is `root` or in the `meshcore` group (`0660`).

## 2. `private key permissions ... are too permissive`
- The backend requires `0600` or stricter on `private.key` and refuses symlinks:
  ```bash
  sudo chown meshcore:meshcore /var/lib/meshcore/keys/private.key
  sudo chmod 0600 /var/lib/meshcore/keys/private.key
  ```

## 3. `interface ownership could not be verified` / `wg0 is reserved`
- MeshCore defaults to `mc0` and refuses to modify `wg0` or any WireGuard interface lacking the `meshcore:` `IFLA_IFALIAS` ownership marker.
- Ensure `wireguard.interface` in `/etc/meshcore/agent.json` is set to `mc0` (or another unused `mc*` name) rather than an existing manual `wg0` interface.

## 4. Reload failed (`Health: degraded`)
- Check `meshcore-agent status` for `Last Error`, then run:
  ```bash
  sudo /usr/local/bin/meshcore-agent validate --config /etc/meshcore/agent.json
  ```
- Fix the JSON error and send `sudo systemctl reload meshcore-agent.service`. Existing healthy tunnels remain active during a failed reload.

## 5. Peer state shows `idle` or `stale`
- WireGuard only performs cryptographic handshakes when traffic flows (or when `PersistentKeepalive` is set and reachable).
- An `idle` or `stale` handshake does not mean the local WireGuard configuration is broken. Check:
  - Peer `endpoint` IP/port reachability and UDP firewall rules (`listen_port`, default `51820`).
  - Bidirectional `public_key` and `allowed_ips` on both peers.
  - Send test ICMP traffic across the tunnel IP to trigger a fresh handshake.

