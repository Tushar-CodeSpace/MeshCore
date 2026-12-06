# MeshCore M2 — Independent Post-Remediation Security & Reliability Audit

- **Date:** 2026-12-06
- **Scope:** Complete uncommitted MeshCore M2 working tree (`M2.1`–`M2.6` plus post-audit remediations)
- **Prior Reports Reviewed:** [M2-SECURITY-AUDIT.md](M2-SECURITY-AUDIT.md), [M2-REMEDIATION-REPORT.md](M2-REMEDIATION-REPORT.md)
- **Auditor Mode:** Read-only (no source files modified; no service installed/enabled/started; host `wg0` untouched)
- **Final Verdict:** **APPROVE WITH CONDITIONS**

---

## 1. Independent Verification of Original Audit Findings

All 11 findings from `M2-SECURITY-AUDIT.md` were re-examined directly in source code and regression tests:

| ID | Original Severity | Remediation Verified? | Source References | Regression Test Evidence | Remaining Concerns |
|---|---|---|---|---|---|
| **HIGH-01** | HIGH | **Verified Fixed** | `deployments/systemd/meshcore-agent.service:24-31`, `cmd/meshcore-agent/service.go:48-55`, `scripts/install.sh:53,63-65` | `TestSystemdUnitMatchesDeploymentFile` (`cmd/meshcore-agent/main_test.go:131-144`) parses non-comment lines to forbid `ConfigurationDirectory=`/`ConfigurationDirectoryMode=` and asserts `ProtectSystem=strict`, `UMask=0027`, `NoNewPrivileges=true`. | None in code; live systemd runtime verification on a disposable host remains pending (Condition 1). |
| **MEDIUM-01** | MEDIUM | **Verified Fixed** | `internal/wireguard/keyload.go:89-110` | `TestLoadPrivateKeySecurityAndRedaction` (`internal/wireguard/backend_test.go:89-103`) verifies `ErrPermissionDenied` for `0640`, `0644`, `0600 \| os.ModeSetuid`, `0600 \| os.ModeSetgid`, and `0600 \| os.ModeSticky`, plus symlink and redaction checks. | None. |
| **MEDIUM-02** | MEDIUM | **Verified Fixed** | `internal/agent/agent.go:157-202, 242-285` | `TestAgentReadinessOnlyAfterSuccessfulReconcileAndLogLevelReload` (`internal/agent/agent_test.go:251-326`) confirms no `READY=1` during failed startup, one `READY=1` after convergence, and no duplicate `READY=1` on subsequent failure/recovery. | See **NEW-LOW-01** below regarding `RELOADING=1` if a post-reload reconcile fails once and recovers on a later tick. |
| **MEDIUM-03** | MEDIUM | **Verified Fixed** | `internal/agent/planner.go:11-15, 67-73, 192-230`, `internal/agent/reconcile.go:101-147, 166-230` | `TestHostnameAndIPReconciliation` (`internal/agent/reconcile_test.go:437-568`) verifies IP match/change, identical hostname+port no-op, hostname port change, hostname change, DNS IP change, and end-to-end `Reconciler` hostname update. | Round-robin DNS returning a single rotating IP between `Apply` and post-apply verify could fail `postPlan` once (retries on backoff). |
| **MEDIUM-04** | MEDIUM | **Verified Fixed** | `internal/config/validate.go:111-116`, `internal/wireguard/backend.go:106-109` | `TestParseAndValidateInvalidConfigs` (`internal/config/config_test.go:416-450`), `TestValidateInterfaceName` (`internal/wireguard/backend_test.go:19-50`), and `TestAgentReadinessOnlyAfterSuccessfulReconcileAndLogLevelReload` (`internal/agent/agent_test.go:244-249`) confirm `wg0`, `tailscale0`, `lo`, `eth0`, and `mc1` are rejected before startup. | `mc-test0` is also permitted by `config.Validate` so isolated netns integration tests (`reconcile_linux_test.go`) can exercise `NewDesiredState`. |
| **MEDIUM-05** | MEDIUM | **Verified Fixed** | `deployments/systemd/meshcore-agent.service`, `cmd/meshcore-agent/service.go` | `gofmt -l ./cmd ./internal` returned empty; `TestSystemdUnitMatchesDeploymentFile` passed (`1.019s` package runtime). | None. |
| **LOW-01** | LOW | **Verified Fixed** | `internal/config/decode.go:19-66` | `TestLoadFileRejectsWorldWritableSymlinkAndUnsafeModes` (`internal/config/config_test.go:478-515`) verifies rejection of `0666`, `0660`, setuid, setgid, sticky, and symlinks (`os.Lstat` + `syscall.O_NOFOLLOW`). | Uses `syscall.O_NOFOLLOW` (Linux/Darwin compatible; Windows not targeted). |
| **LOW-02** | LOW | **Verified Fixed** | `internal/agent/ipc.go:55-58, 98-130`, `deployments/systemd/meshcore-agent.service:11` | `TestAgentLifecycleReloadRecoveryAndIPC` (`internal/agent/agent_test.go`) verifies `0660` permissions, `405` on `POST`, and status queries via atomic `0700` staging directory rename. | None. |
| **LOW-03** | LOW | **Verified Fixed** | `internal/wireguard/backend.go:205-249`, `internal/wireguard/backend_linux.go:286`, `internal/config/validate.go:294-300, 391-401` | `TestToWireGuardPeerConfigs` (`internal/wireguard/backend_test.go`) tests `+51820` rejection and canceled `ctx` abort; `TestParseAndValidateInvalidConfigs` tests `+51820` rejection. | None. |
| **LOW-04** | LOW | **Verified Fixed** | `internal/agent/lifecycle.go:12-26`, `internal/agent/agent.go:78-87, 274-276`, `internal/wireguard/backend_linux.go:141-174` | `TestAgentReadinessOnlyAfterSuccessfulReconcileAndLogLevelReload` verifies `slog.LevelVar` reload to `LevelDebug`; `TestCreateManagedWireGuardLinkRollsBackOnAliasFailure` (`internal/wireguard/backend_linux_test.go:245-254`) verifies `LinkDel` rollback on alias failure. | None. |
| **LOW-05** | LOW | **Verified Fixed** | `cmd/meshcore-agent/service.go:133-214`, `scripts/install.sh:45-67` | `TestSystemdUnitMatchesDeploymentFile` checks `installServiceUnit(defaultSystemdUnitPath, true)` dry-run provisioning output. | `scripts/install.sh` also validates existing `/etc/meshcore/agent.json`; `service install` leaves validation to the user. |

---

## 2. Newly Discovered Issues & Observations

### NEW-LOW-01 — `RELOADING=1` completion gap if immediate post-reload reconcile fails transiently *(Resolved in follow-up)*
- **Severity:** **LOW** (Resolved)
- **Location:** `internal/agent/agent.go:45-47, 156-205, 240-316`
- **Original finding:** When `readySent` is `true` and a valid `SIGHUP` reload arrives, `handleReload` sends `RELOADING=1`. Previously, if the immediate `reconcileOnce` failed transiently (`ok == false`), `READY=1` was not sent, and when the next periodic backoff tick succeeded (`ok == true`), `if ok && !readySent` evaluated to `false`, leaving systemd in `Reloading` state until another `SIGHUP`.
- **Follow-up resolution verified:** Added concurrency-safe `notifyMu`, `readySent`, `reloadingPending`, `beginReloadTransition()`, and `completeReadyTransition()` in `internal/agent/agent.go`. Verified by `TestReloadReadinessTransitionsRecoveryAndConcurrency` (`internal/agent/agent_test.go`) covering successful reload, failed immediate post-reload reconcile with recovery, invalid reload preservation, multiple/concurrent reloads under `-race`, and absence of duplicate `READY=1` notifications.

### NEW-INFO-01 — Minor UI/UX observation
- `cmd/meshcore-agent/main.go:241` (`fetchInterfaceStatusText`) prints `State: DOWN` when `Exists: false` (`FormatStatusText` prints `MISSING`).
- *(Note: The pre-existing trailing blank line at EOF in `docs/test-results/M1-INTEGRATION-TEST.md` was removed in the follow-up cleanup so `git diff --check` passes cleanly across the entire working tree.)*

---

## 3. Verification Results (Independent Run)

Executed against the complete working tree on `go1.26.8 linux/amd64`:

| Check | Result | Observed Output / Timing |
|---|---|---|
| `gofmt -l ./cmd ./internal` | **PASSED** | Empty output (0 unformatted files) |
| `go test -race -count=1 -v ./...` | **PASSED** | `cmd/meshcore-agent` `1.019s` (3/3), `internal/agent` `2.249s` (8/8, incl. isolated netns), `internal/config` `1.020s` (4/4 + 34 subtests), `internal/wireguard` `2.175s` (10/10, incl. isolated netns) |
| `go vet ./...` | **PASSED** | Exit code 0 |
| `make build` | **PASSED** | Built `bin/meshcore-agent` |
| `GOOS=darwin go build ./cmd/meshcore-agent ./internal/...` | **PASSED** | Cross-compilation clean |
| `bash -n scripts/install.sh scripts/uninstall.sh` | **PASSED** | Exit code 0 |
| `systemd-analyze verify deployments/systemd/meshcore-agent.service` | **PASSED** | Zero unit syntax/directive warnings; notes `/usr/local/bin/meshcore-agent` not installed on host (expected) |
| `git diff --check` | **PRE-EXISTING ONLY** | Only `docs/test-results/M1-INTEGRATION-TEST.md:125: new blank line at EOF.` |
| `ip link show type wireguard` | **VERIFIED UNTOUCHED** | Host `wg0` remained `<POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420` |

---

## 4. Verified Behavior vs. Unverified Runtime Assumptions

- **Verified:** All M2 config validation, private-key loading/redaction, `mc0` ownership checks, reconciliation planning/idempotency/hostname updates, daemon `READY=1` gating, `SIGHUP` fallback + `LevelVar` reload, Unix IPC `0660`/`GET`-only enforcement, unit tests, race detector checks, and isolated user+network namespace Netlink/`wgctrl` kernel tests (`mc-test0`).
- **Unverified on live host (by design):** Execution of `scripts/install.sh`, `scripts/uninstall.sh`, `meshcore-agent service install`, `systemctl start meshcore-agent.service` (including `MemoryDenyWriteExecute=true` and `ProtectSystem=strict` under live systemd), and live two-node `mc0` tunnel traffic between `Nido-pc` and `nido-NUC13ANHi5`.

---

## 5. Final Verdict

**APPROVE WITH CONDITIONS**

All 11 findings from the initial security audit are verified remediated with matching regression tests, and all static, race, cross-compile, and isolated namespace checks pass without touching host networking. M2 is approved to proceed subject to these two conditions:

1. **Live systemd & two-node `mc0` smoke verification:** Before tagging or deploying M2 to production-like hosts, run `scripts/install.sh`, `systemctl enable --now meshcore-agent.service`, `systemctl reload meshcore-agent.service`, and `scripts/uninstall.sh` on a disposable Ubuntu test pair to confirm live systemd sandboxing (`ProtectSystem=strict`, `MemoryDenyWriteExecute=true`, `CAP_NET_ADMIN`) and `mc0` data-plane traffic.
2. *(Completed in follow-up)* `NEW-LOW-01` (`reloadingPending` completion) and the pre-existing EOF blank line in `docs/test-results/M1-INTEGRATION-TEST.md` have been resolved and verified.

