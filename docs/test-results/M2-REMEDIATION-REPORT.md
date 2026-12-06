# MeshCore M2 — Security & Reliability Audit Remediation Report

- **Date:** 2026-12-06
- **Audit Record:** [M2-SECURITY-AUDIT.md](M2-SECURITY-AUDIT.md)
- **Status:** Remediated; ready for independent re-audit (uncommitted working-tree changes; no service activated; host networking untouched)

---

## 1. Summary of Remediations

All confirmed findings from `M2-SECURITY-AUDIT.md` (`1 HIGH`, `5 MEDIUM`, `5 LOW` covering all 6 Phase 3 items) have been remediated with regression tests:

| Finding | Severity | Status | Changed Files | Regression Tests |
|---|---|---|---|---|
| **HIGH-01:** `ConfigurationDirectory=meshcore` granted `/etc/meshcore` write ownership to `meshcore` | HIGH | **Fixed** | `deployments/systemd/meshcore-agent.service`, `cmd/meshcore-agent/service.go`, `docs/architecture/M2-AGENT-ARCHITECTURE.md`, `docs/architecture/M2-AUTONOMOUS-AGENT.md` | `TestSystemdUnitMatchesDeploymentFile` (`cmd/meshcore-agent/main_test.go`) asserts `ConfigurationDirectory=`/`ConfigurationDirectoryMode=` directives are absent and `ProtectSystem=strict`, `UMask=0027`, `NoNewPrivileges=true` are present |
| **MEDIUM-01:** `LoadPrivateKey` stripped special permission bits via `.Perm()` | MEDIUM | **Fixed** | `internal/wireguard/keyload.go` | `TestLoadPrivateKeySecurityAndRedaction` (`internal/wireguard/backend_test.go`) tests `0600 \| os.ModeSetuid` (`04600`), `0600 \| os.ModeSetgid` (`02600`), `0600 \| os.ModeSticky` (`01600`), `0640`, and `0644` |
| **MEDIUM-02:** `READY=1` sent unconditionally before initial convergence | MEDIUM | **Fixed** | `internal/agent/agent.go` | `TestAgentReadinessOnlyAfterSuccessfulReconcileAndLogLevelReload` (`internal/agent/agent_test.go`) verifies no `READY=1` on failed startup, exactly one `READY=1` once converged, and no duplicate `READY=1` on subsequent failures |
| **MEDIUM-03:** `endpointsMatch` ignored hostname/port changes on connected peers | MEDIUM | **Fixed** | `internal/agent/planner.go`, `internal/agent/reconcile.go` | `TestHostnameAndIPReconciliation` (`internal/agent/reconcile_test.go`) tests IP match/change, identical hostname+port no-op, hostname port change, hostname change, DNS IP change, and end-to-end `Reconciler` hostname update |
| **MEDIUM-04:** `config.Validate` allowed `wg0`/`tailscale0`/`lo` while backend rejected `wg0` | MEDIUM | **Fixed** | `internal/config/validate.go`, `internal/wireguard/backend.go` | `TestParseAndValidateInvalidConfigs` (`internal/config/config_test.go`), `TestValidateInterfaceName` (`internal/wireguard/backend_test.go`), `TestAgentReadinessOnlyAfterSuccessfulReconcileAndLogLevelReload` (`internal/agent/agent_test.go`) |
| **MEDIUM-05:** `gofmt` drift and `deployments/systemd/meshcore-agent.service` EOF mismatch | MEDIUM | **Fixed** | `deployments/systemd/meshcore-agent.service`, `cmd/meshcore-agent/*`, `internal/agent/*` | `gofmt -l ./cmd ./internal` (empty) and `TestSystemdUnitMatchesDeploymentFile` |
| **LOW-01:** `config.LoadFile` followed symlinks and allowed `0660`/special bits | LOW | **Fixed** | `internal/config/decode.go` | `TestLoadFileRejectsWorldWritableSymlinkAndUnsafeModes` (`internal/config/config_test.go`) tests symlink, `0666`, `0660`, setuid, setgid, and sticky bits |
| **LOW-02:** Brief pre-`chmod` window in `StartIPCServer` | LOW | **Fixed** | `internal/agent/ipc.go`, `deployments/systemd/meshcore-agent.service`, `cmd/meshcore-agent/service.go` | `TestAgentLifecycleReloadRecoveryAndIPC` verifies `0660` socket permissions via atomic `0700` staging directory rename + `UMask=0027` in systemd |
| **LOW-03:** Blocking DNS in `resolveEndpointUDPAddr` without `ctx`; `+port` accepted by `validateEndpoint` | LOW | **Fixed** | `internal/wireguard/backend.go`, `internal/wireguard/backend_linux.go`, `internal/config/validate.go` | `TestToWireGuardPeerConfigs` (`internal/wireguard/backend_test.go`) and `TestParseAndValidateInvalidConfigs` (`internal/config/config_test.go`) test `+51820` rejection and canceled `ctx` DNS abort |
| **LOW-04:** `SIGHUP` ignored `log_level`; `CreateInterface` left orphaned link if `LinkSetAlias` failed | LOW | **Fixed** | `internal/agent/lifecycle.go`, `internal/agent/agent.go`, `internal/wireguard/backend_linux.go` | `TestAgentReadinessOnlyAfterSuccessfulReconcileAndLogLevelReload` verifies `slog.LevelVar` reload; `TestCreateManagedWireGuardLinkRollsBackOnAliasFailure` (`internal/wireguard/backend_linux_test.go`) verifies `LinkDel` rollback |
| **LOW-05:** `service install` did not provision `meshcore` user/directories like `scripts/install.sh` | LOW | **Fixed** | `cmd/meshcore-agent/service.go` | `TestSystemdUnitMatchesDeploymentFile` verifies `installServiceUnit(defaultSystemdUnitPath, true)` dry-run provisioning output; production provisioning path aligned with `scripts/install.sh` |
| **NEW-LOW-01 (post-remediation audit):** `RELOADING=1` completion gap if immediate post-reload reconcile fails transiently | LOW | **Fixed** | `internal/agent/agent.go`, `docs/test-results/M1-INTEGRATION-TEST.md` | `TestReloadReadinessTransitionsRecoveryAndConcurrency` (`internal/agent/agent_test.go`) verifies `reloadingPending` retention on failed post-reload reconcile, `READY=1` on recovery tick, no duplicate `READY=1` during normal ticks, invalid reload preservation, and concurrent reload safety under `-race` |

---

## 2. Verification Results

Executed against the final working tree on `go1.26.8 linux/amd64`:

- `gofmt -l ./cmd ./internal` — **PASSED** (zero unformatted files).
- `go test -race -count=1 ./...` — **PASSED**:
  - `github.com/Tushar-CodeSpace/MeshCore/cmd/meshcore-agent` (`1.017s`)
  - `github.com/Tushar-CodeSpace/MeshCore/internal/agent` (`2.264s`, including `TestReconcilerInIsolatedNetns`)
  - `github.com/Tushar-CodeSpace/MeshCore/internal/config` (`1.017s`)
  - `github.com/Tushar-CodeSpace/MeshCore/internal/wireguard` (`2.164s`, including `TestLinuxBackendInIsolatedNetns`)
- `go vet ./...` — **PASSED**.
- `make build` — **PASSED** (`bin/meshcore-agent`).
- `GOOS=darwin go build ./cmd/meshcore-agent ./internal/...` — **PASSED**.
- `bash -n scripts/install.sh scripts/uninstall.sh` — **PASSED**.
- `systemd-analyze verify deployments/systemd/meshcore-agent.service` — **PASSED** (zero syntax or directive warnings; notes `/usr/local/bin/meshcore-agent` is not installed on host, as expected).
- `git diff --check` on all M2 files — **PASSED** (overall `git diff --check` reports only the pre-existing trailing blank line in `docs/test-results/M1-INTEGRATION-TEST.md:125`, preserved per non-discard rules).

---

## 3. Unresolved Items & Safety Confirmation

- **Deliberate scope boundaries:** Live host execution of `scripts/install.sh`, `scripts/uninstall.sh`, `meshcore-agent service install`, and `systemctl start meshcore-agent.service` remains unexecuted on the development machines to avoid disturbing the active M1 environment.
- **Host networking & systemd confirmation:** `ip link show type wireguard` confirmed host `wg0` remained completely untouched (`<POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420`), no `mc0` interface was created on the host, no routes or firewall rules were changed, and no systemd service was installed, enabled, or started.

