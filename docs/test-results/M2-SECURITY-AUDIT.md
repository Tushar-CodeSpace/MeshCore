# MeshCore M2 — Independent Security & Reliability Audit

- **Date:** 2026-12-06
- **Scope:** Uncommitted M2 implementation (`M2.4`, `M2.5`, `M2.6`) and supporting M2.2/M2.3 code in `~/dev_lab/MeshCore`
- **Auditor mode:** Read-only adversarial review (no source files modified; no service installed, enabled, or started; host `wg0` untouched)
- **Final Recommendation:** **BLOCK** (pending remediation of 1 failing unit test, `gofmt` CI failure, 1 HIGH privilege-boundary flaw, and 4 MEDIUM security/correctness issues)
- **Remediation Status:** All findings below have been addressed in a separate remediation pass; see [M2-REMEDIATION-REPORT.md](M2-REMEDIATION-REPORT.md) for fixes, regression tests, and updated verification results prior to re-audit.

---

## 1. Audit Scope & Verification Commands Executed

Inspected files:
- `internal/config/` (`decode.go`, `validate.go`)
- `internal/wireguard/` (`keyload.go`, `backend.go`, `backend_linux.go`)
- `internal/agent/` (`state.go`, `planner.go`, `executor.go`, `reconcile.go`, `agent.go`, `ipc.go`, `status.go`, `lifecycle.go`)
- `cmd/meshcore-agent/` (`main.go`, `service.go`, `main_test.go`)
- `deployments/systemd/meshcore-agent.service`
- `scripts/` (`install.sh`, `uninstall.sh`)

Commands executed against the unmodified working tree:
- `gofmt -l ./cmd ./internal`
- `go test -race -count=1 ./...`
- `go test -race -count=1 -v ./cmd/meshcore-agent`
- `go vet ./...`
- `make build`
- `GOOS=darwin go build ./cmd/meshcore-agent ./internal/...`
- `bash -n scripts/install.sh scripts/uninstall.sh`
- `systemd-analyze verify deployments/systemd/meshcore-agent.service`
- `ip link show type wireguard`
- `git status --short`
- `git diff --check`

---

## 2. Verification Results Summary

| Check | Result | Notes |
|---|---|---|
| `gofmt -l ./cmd ./internal` | **FAILED** | Listed 10 unformatted Go files (`cmd/meshcore-agent/service.go`, `internal/agent/{executor,ipc,lifecycle,monitor,planner,reconcile,reconcile_linux_test,recovery,state}.go`), each containing an extra trailing blank line at EOF. Would fail `.github/workflows/go.yml` format gate. |
| `go test -race -count=1 ./...` | **FAILED** | `cmd/meshcore-agent` failed `TestSystemdUnitMatchesDeploymentFile` (`main_test.go:129`: `deployments/systemd/meshcore-agent.service` ends with `\n\n`, differing from `systemdUnitTemplate`). `internal/agent`, `internal/config`, and `internal/wireguard` passed (`2.155s`, `1.019s`, `2.117s`). |
| `go vet ./...` | **PASSED** | Zero warnings. |
| `make build` | **PASSED** | Built `bin/meshcore-agent`. |
| `GOOS=darwin go build ./cmd/meshcore-agent ./internal/...` | **PASSED** | Non-Linux stub compiled cleanly. |
| `bash -n scripts/install.sh scripts/uninstall.sh` | **PASSED** | Syntax valid. |
| `systemd-analyze verify deployments/systemd/meshcore-agent.service` | **PASSED (with expected host note)** | Zero unit syntax/directive warnings; notes `/usr/local/bin/meshcore-agent` is not installed on host (expected). |
| `git diff --check` | **FAILED (pre-existing)** | `docs/test-results/M1-INTEGRATION-TEST.md:125: new blank line at EOF.` |
| Host `ip link show type wireguard` | **VERIFIED UNTOUCHED** | Host `wg0` remained `<POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420`. |

---

## 3. Audit Findings

### HIGH-01 — `ConfigurationDirectory=meshcore` grants `/etc/meshcore` directory ownership and write access to the daemon
- **Severity:** **HIGH**
- **Area:** Privilege and isolation / systemd
- **References:**
  - `deployments/systemd/meshcore-agent.service:9-10, 24-25, 32`
  - `scripts/install.sh:53, 63-65`
- **Description:**
  `deployments/systemd/meshcore-agent.service:24-25` sets `ConfigurationDirectory=meshcore` and `ConfigurationDirectoryMode=0750` alongside `User=meshcore` and `Group=meshcore`. In systemd, `ConfigurationDirectory=` causes systemd to `chown` `/etc/meshcore` to `meshcore:meshcore` and whitelist `/etc/meshcore` for writing despite `ProtectSystem=strict`. Although `scripts/install.sh:53,64-65` sets `/etc/meshcore` to `root:meshcore 0750` and `/etc/meshcore/agent.json` to `root:meshcore 0640`, systemd overrides the directory ownership on unit start. Because `meshcore` then has `rwx` permissions on `/etc/meshcore`, a compromised daemon process can `unlink` and replace `/etc/meshcore/agent.json`, defeating the read-only trust boundary for peer authorization and interface selection.
- **Reproduction:**
  Start `meshcore-agent.service` under systemd with `ConfigurationDirectory=meshcore` and `User=meshcore`; `stat -c '%U:%G %a' /etc/meshcore` becomes `meshcore:meshcore 750`, allowing user `meshcore` to replace `agent.json` in place.
- **Recommended Remediation (separate pass):**
  Remove `ConfigurationDirectory=meshcore` and `ConfigurationDirectoryMode=0750` from `deployments/systemd/meshcore-agent.service`. Rely on `scripts/install.sh` creating `/etc/meshcore` (`0750 root:meshcore`) and `/etc/meshcore/agent.json` (`0640 root:meshcore`), which remains readable under `ProtectSystem=strict` without granting write access to `meshcore`.

---

### MEDIUM-01 — `LoadPrivateKey` strips special permission bits via `.Perm()`, failing to reject setuid/setgid/sticky bits
- **Severity:** **MEDIUM**
- **Area:** Private-key security
- **References:**
  - `internal/wireguard/keyload.go:92-100`
- **Description:**
  `internal/wireguard/keyload.go:92` validates permissions using `finfo.Mode().Perm()`:
  ```go
  if perm := finfo.Mode().Perm(); perm&0177 != 0 {
  ```
  In Go's `io/fs.FileMode`, `.Perm()` masks with `0777` (`ModePerm`), discarding `os.ModeSetuid`, `os.ModeSetgid`, and `os.ModeSticky`. A private key file with mode `04600`, `02600`, or `01600` yields `Perm() == 0600` and is accepted, violating the security requirement to reject setuid, setgid, and sticky permission bits.
- **Reproduction:**
  Create a valid WireGuard `private.key`, run `chmod 4600 private.key` (or `2600` / `1600`), and call `wireguard.LoadPrivateKey(path)`. It succeeds instead of returning `ErrPermissionDenied`.
- **Recommended Remediation (separate pass):**
  Explicitly reject `finfo.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0` in `LoadPrivateKey` and add unit test cases for `04600`, `02600`, and `01600`.

---

### MEDIUM-02 — systemd `READY=1` notification sent unconditionally even when initial reconciliation fails
- **Severity:** **MEDIUM**
- **Area:** Daemon reliability / systemd
- **References:**
  - `internal/agent/agent.go:151-153`
  - `deployments/systemd/meshcore-agent.service:8`
- **Description:**
  `Agent.Run` (`internal/agent/agent.go:151-153`) executes:
  ```go
  a.status.SetLifecycle("running")
  nextDelay := a.reconcileOnce(runCtx)
  a.notify("READY=1")
  ```
  `a.notify("READY=1")` is sent even when `reconcileOnce` failed (e.g., missing/unreadable `private.key`, missing `CAP_NET_ADMIN`, or `ErrOwnershipMismatch` on `mc0`). Under `Type=notify`, `systemctl start meshcore-agent.service` reports success immediately while the WireGuard interface is not initialized.
- **Reproduction:**
  Configure `/etc/meshcore/agent.json` pointing to a non-existent `private_key_file` and start the agent under systemd (`Type=notify`). `reconcileOnce` logs an error and enters backoff retry, yet `READY=1` is immediately sent to `$NOTIFY_SOCKET`.
- **Recommended Remediation (separate pass):**
  Send `READY=1` only after the first `reconcileOnce` converges (or fail startup if initial convergence fails), while keeping the IPC status socket available during startup if desired.

---

### MEDIUM-03 — `endpointsMatch` ignores hostname/port changes for already-connected peers
- **Severity:** **MEDIUM**
- **Area:** Reconciliation correctness
- **References:**
  - `internal/agent/planner.go:179-198`
- **Description:**
  In `endpointsMatch` (`internal/agent/planner.go:194-196`):
  ```go
  if dErr != nil && actual != "" {
      return true
  }
  ```
  When `desired.Endpoint` is a hostname (`netip.ParseAddrPort` returns an error `dErr != nil`), any non-empty kernel endpoint `actual != ""` causes `endpointsMatch` to return `true`. If an operator updates a peer's hostname endpoint in `/etc/meshcore/agent.json` (for example from `old.example.com:51820` to `new.example.com:51821`) and reloads via `SIGHUP`, `BuildPlan` treats the peer as unchanged and never updates the kernel endpoint.
- **Reproduction:**
  Configure a peer with `endpoint: "a.example.com:51820"` while kernel `PeerState.Endpoint` is `"198.51.100.1:51820"`. Change `agent.json` to `"b.example.com:51821"` and run `BuildPlan`. `UpsertPeers` is empty and the peer is marked `PreservedPeers`.
- **Recommended Remediation (separate pass):**
  Track or compare the resolved port and/or last applied hostname->IP mapping (or re-resolve when the configured endpoint string changes across reloads).

---

### MEDIUM-04 — Validation mismatch between `config.Validate` (`validate` CLI) and `wireguard.ValidateInterfaceName` (`run` CLI)
- **Severity:** **MEDIUM**
- **Area:** Privilege and isolation / Configuration validation
- **References:**
  - `internal/config/validate.go:87-111`
  - `internal/wireguard/backend.go:89-110`
- **Description:**
  `internal/config/validate.go:87-111` does not reject reserved interface names (`wg0`, `tailscale0`, `lo`, `eth0`, etc.), whereas `internal/wireguard/backend.go:96` rejects `"wg0"` with `ErrOwnershipMismatch`. As a result, `meshcore-agent validate` reports `"Configuration valid"` for `"interface": "wg0"`, while `meshcore-agent run` fails during planning. Additionally, `"tailscale0"` or `"wg1"` are not in the explicit reservation list (though existing links are protected by `CreateInterface` and `IFLA_IFALIAS` checks).
- **Reproduction:**
  Run `./bin/meshcore-agent validate --config` on a config with `"interface": "wg0"`. It exits `0` (`Configuration valid`), whereas `Agent.Run` fails in `BuildPlan`.
- **Recommended Remediation (separate pass):**
  Reserve `wg0` (and well-known non-MeshCore names such as `wg*`, `tailscale*`, `lo`, `docker*`) consistently in both `internal/config` and `internal/wireguard`.

---

### MEDIUM-05 — Drift between `deployments/systemd/meshcore-agent.service` and embedded `systemdUnitTemplate` breaks unit tests and `gofmt` CI fails
- **Severity:** **MEDIUM**
- **Area:** Build / CI / Systemd packaging
- **References:**
  - `cmd/meshcore-agent/main_test.go:123-130`
  - `cmd/meshcore-agent/service.go:17-64, 174`
  - `deployments/systemd/meshcore-agent.service:48`
  - Unformatted files: `cmd/meshcore-agent/service.go`, `internal/agent/{executor,ipc,lifecycle,monitor,planner,reconcile,reconcile_linux_test,recovery,state}.go`
- **Description:**
  `deployments/systemd/meshcore-agent.service` has an extra trailing newline (`\n\n` at EOF), causing `TestSystemdUnitMatchesDeploymentFile` (`cmd/meshcore-agent/main_test.go:128-129`) to fail. Additionally, 10 Go files have an extra trailing blank line at EOF, causing `gofmt -l ./cmd ./internal` to fail.
- **Reproduction:**
  Run `gofmt -l ./cmd ./internal` and `go test -race -count=1 ./...`. Both exit non-zero / report failures.
- **Recommended Remediation (separate pass):**
  Run `gofmt -w ./cmd ./internal`, remove the extra trailing newline in `deployments/systemd/meshcore-agent.service` (or embed it with `//go:embed` if relocated under `cmd/meshcore-agent`), and re-run `go test -race -count=1 ./...`.

---

### LOW-01 — `config.LoadFile` uses `os.Stat` (follows symlinks) and allows group-writable or special-bit config files
- **Severity:** **LOW**
- **Area:** Configuration / Privilege boundary
- **References:**
  - `internal/config/decode.go:21-35`
- **Description:**
  Unlike `LoadPrivateKey`, `config.LoadFile` uses `os.Stat(path)` (which follows symlinks) followed by `os.ReadFile(path)` (separate open), and only checks `info.Mode().Perm()&0002 != 0` (permitting `0660` group-writable or setuid/setgid/sticky modes).
- **Recommended Remediation (separate pass):**
  Use `os.Lstat` + `O_NOFOLLOW` and reject special permission bits (`ModeSetuid|ModeSetgid|ModeSticky`) and group-writable (`0020`) permissions on production config loads (keeping test compatibility in mind).

---

### LOW-02 — Brief pre-`chmod` permission window in `StartIPCServer`
- **Severity:** **LOW**
- **Area:** IPC security
- **References:**
  - `internal/agent/ipc.go:55-63`
- **Description:**
  `StartIPCServer` calls `net.Listen("unix", socketPath)` (creating the socket under the current process `umask`) and then calls `os.Chmod(socketPath, 0660)` (`ipc.go:59`). Between `Listen` and `Chmod`, a permissive `umask` could briefly create the socket with `0755`/`0644`. In production this is mitigated because `/run/meshcore` is `0750` (`meshcore:meshcore`), preventing non-group users from traversing into the directory.
- **Recommended Remediation (separate pass):**
  Ensure `UMask=0027` in `meshcore-agent.service` or use a scoped umask / directory traversal guarantees consistently.

---

### LOW-03 — Hostname resolution in `resolveEndpointUDPAddr` ignores `ctx` cancellation; `validateEndpoint` accepts `+port`
- **Severity:** **LOW**
- **Area:** WireGuard backend / Config validation
- **References:**
  - `internal/wireguard/backend.go:209`
  - `internal/config/validate.go:288`
- **Description:**
  `resolveEndpointUDPAddr` (`internal/wireguard/backend.go:209`) calls `net.ResolveUDPAddr("udp", endpoint)`, which does not accept `ctx` and can block shutdown if DNS is slow/unreachable. Separately, `validateEndpoint` (`internal/config/validate.go:288`) uses `strconv.Atoi(portStr)` which accepts `"+51820"`, whereas `net.ResolveUDPAddr` rejects it.
- **Recommended Remediation (separate pass):**
  Use `(&net.Resolver{}).LookupIPAddr(ctx, host)` with `ctx`, and reject non-digit port strings in `validateEndpoint`.

---

### LOW-04 — `SIGHUP` reload does not apply updated `agent.log_level`; `CreateInterface` can leave an un-aliased link on partial failure
- **Severity:** **LOW**
- **Area:** Daemon reliability / WireGuard backend
- **References:**
  - `internal/agent/agent.go:240-248`
  - `internal/wireguard/backend_linux.go:145-161`
- **Description:**
  1. `Agent.handleReload` updates `desired`, `reconcileEvery`, and `staleThreshold`, but `a.logger` retains its startup `slog.Level`.
  2. In `LinuxBackend.CreateInterface`, if `nl.LinkAdd` succeeds (`line 145`) and `nl.LinkSetAlias` fails (`line 157`), the interface exists without `meshcore:managed`, causing subsequent reconciles to fail with `ErrOwnershipMismatch` without cleaning up the half-created link.
- **Recommended Remediation (separate pass):**
  Use `slog.LevelVar` to update log levels dynamically on `SIGHUP`, and roll back (`nl.LinkDel`) if `LinkSetAlias` fails inside `CreateInterface`.

---

### LOW-05 — `meshcore-agent service install` does not provision `meshcore` user/directories unlike `scripts/install.sh`
- **Severity:** **LOW**
- **Area:** Installer / CLI operations
- **References:**
  - `cmd/meshcore-agent/service.go:114-136`
  - `scripts/install.sh:45-60`
- **Description:**
  `service install` writes `/etc/systemd/system/meshcore-agent.service` and prints a reminder to ensure user `meshcore`, keys, and config exist, whereas `scripts/install.sh` provisions them. Starting the unit right after `service install` without running `install.sh` will fail in systemd due to missing user/directories. This is documented in the command output (`service.go:133`), so impact is low.

---

### INFORMATIONAL-01 — Positive security and reliability controls verified
- **Private key redaction & handling:** `PrivateKey` (`internal/wireguard/keyload.go:18-45`) implements `String()`, `GoString()`, `MarshalText()`, and `LogValue()` returning `"[REDACTED]"`. `LoadPrivateKey` uses `os.Lstat` + `syscall.O_NOFOLLOW`, validates regular files and `wgtypes.ParseKey`, and rejects all-zero keys. `DesiredState`, `Plan`, `StatusSnapshot`, and `agent.json` (`DisallowUnknownFields`) never store or expose private keys.
- **IPC read-only enforcement:** `StartIPCServer` (`internal/agent/ipc.go:65-115`) accepts only `GET` requests (`405` on non-GET), caps request bodies at `1024` bytes (`http.MaxBytesReader`), caps headers (`4096`), sets 2s timeouts, and binds only to a Unix domain socket.
- **Non-destructive reconciliation & tunnel preservation:** `Executor.Apply` passes `removeKeys = nil` to `ApplyPeers`, preserving unknown peers (`Plan.UnknownPeers`). `LinuxBackend.ApplyPeers` uses `ReplacePeers: false`. `Agent.Run` does not bring down or delete `mc0` on `SIGTERM`/`SIGINT` (`agent.go:160-165`). Handshake classification (`internal/agent/monitor.go:9-27`) never resets peers or interfaces on `idle`/`stale` handshakes.
- **Single-goroutine reconciliation:** `Agent.Run` runs `reconcileOnce` synchronously in the main event loop (`agent.go:158-180`), eliminating concurrent reconciliation races, and `go test -race` passed across `internal/agent`, `internal/config`, and `internal/wireguard`.
- **Uninstaller safety:** `scripts/uninstall.sh` stops/disables only `meshcore-agent.service`, removes only `/etc/systemd/system/meshcore-agent.service` and `/usr/local/bin/meshcore-agent`, and explicitly preserves `/etc/meshcore`, `/var/lib/meshcore`, and all WireGuard interfaces.

---

## 4. Verified Behavior vs. Assumptions

### Directly Verified in This Audit
- Go unit tests, `-race` execution, mocked backend tests, and isolated user+network namespace kernel Netlink/`wgctrl` integration tests (`mc-test0`) passed in `internal/agent`, `internal/config`, and `internal/wireguard`.
- `TestSystemdUnitMatchesDeploymentFile` and `gofmt -l ./cmd ./internal` **failed** against the current working tree.
- `go vet ./...`, `make build`, `GOOS=darwin` cross-compilation, `bash -n`, and `systemd-analyze verify` (syntax/directives) passed.
- Host `wg0` remained completely unmodified.

### Assumptions (Not Live-Verified on Target Host)
- Live execution of `scripts/install.sh`, `scripts/uninstall.sh`, `systemctl enable/start/reload/stop meshcore-agent.service`, and `meshcore-agent run` on `/etc/meshcore/agent.json` managing a host `mc0` interface across two physical hosts were **not** executed (prohibited by development-machine safety rules).
- Behavior of systemd `ProtectSystem=strict` + `CAP_NET_ADMIN` + `MemoryDenyWriteExecute=true` on the Go binary under live systemd execution is inferred from unit inspection and `systemd-analyze verify`, not runtime execution. (Note: `MemoryDenyWriteExecute=true` is normally compatible with Go runtime binaries on Linux amd64, though live verification on the target distro should confirm no unexpected mmap `PROT_EXEC` failures.)

---

## 5. Final Recommendation

**BLOCK**

Do not merge or release M2 until the following remediation items are completed in a separate pass:
1. Fix `gofmt` formatting on the 10 Go files and align `deployments/systemd/meshcore-agent.service` EOF newline so `TestSystemdUnitMatchesDeploymentFile` and `gofmt -l` pass.
2. Remove `ConfigurationDirectory=meshcore` from `deployments/systemd/meshcore-agent.service` (HIGH-01).
3. Reject `os.ModeSetuid | os.ModeSetgid | os.ModeSticky` in `LoadPrivateKey` (MEDIUM-01).
4. Gate `READY=1` on successful initial reconciliation convergence (MEDIUM-02).
5. Fix hostname/port endpoint change detection in `endpointsMatch` (MEDIUM-03).
6. Align reserved interface validation (`wg0`, etc.) between `internal/config` and `internal/wireguard` (MEDIUM-04).

