package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestBackoffBoundsAndReset(t *testing.T) {
	b := NewBackoff(10*time.Millisecond, 80*time.Millisecond)
	for i := 0; i < 6; i++ {
		d := b.Next()
		if d < 10*time.Millisecond || d > 80*time.Millisecond {
			t.Fatalf("backoff delay %v out of bounds [10ms, 80ms]", d)
		}
	}
	if b.Attempts() != 6 {
		t.Fatalf("expected 6 attempts, got %d", b.Attempts())
	}
	b.Reset()
	if b.Attempts() != 0 {
		t.Fatalf("expected 0 attempts after reset, got %d", b.Attempts())
	}
}

func TestClassifyPeerHandshake(t *testing.T) {
	now := time.Now().UTC()
	stale := 180 * time.Second

	if got := ClassifyPeerHandshake(time.Time{}, stale, now); got != "never_connected" {
		t.Fatalf("expected never_connected, got %s", got)
	}
	if got := ClassifyPeerHandshake(now.Add(-30*time.Second), stale, now); got != "active" {
		t.Fatalf("expected active, got %s", got)
	}
	if got := ClassifyPeerHandshake(now.Add(-200*time.Second), stale, now); got != "idle" {
		t.Fatalf("expected idle, got %s", got)
	}
	if got := ClassifyPeerHandshake(now.Add(-400*time.Second), stale, now); got != "stale" {
		t.Fatalf("expected stale, got %s", got)
	}
}

func TestAgentLifecycleReloadRecoveryAndIPC(t *testing.T) {
	dir := t.TempDir()
	keyPath, rawPriv, _ := writeTempPrivateKey(t)
	peer1, _ := wgtypes.GeneratePrivateKey()
	peer2, _ := wgtypes.GeneratePrivateKey()

	cfgPath := filepath.Join(dir, "agent.json")
	writeCfg := func(peersJSON string) {
		content := fmt.Sprintf(`{
			"version": 1,
			"node": {"name": "node-a"},
			"wireguard": {
				"interface": "mc0",
				"private_key_file": %q,
				"address": "10.90.0.1/24",
				"listen_port": 51820,
				"peers": %s
			},
			"agent": {
				"reconcile_interval_seconds": 30,
				"handshake_stale_seconds": 180,
				"log_level": "debug"
			}
		}`, keyPath, peersJSON)
		if err := os.WriteFile(cfgPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	writeCfg(fmt.Sprintf(`[{"name":"p1","public_key":%q,"allowed_ips":["10.90.0.2/32"]}]`, peer1.PublicKey().String()))

	sockPath := filepath.Join(dir, "run", "agent.sock")
	var logBuf syncBuffer
	logger := NewLogger("debug", &logBuf)

	var notifyMu sync.Mutex
	var notifications []string

	fb := newFakeBackend()
	ag, err := New(Options{
		ConfigPath:   cfgPath,
		Version:      "test-v2",
		SocketPath:   sockPath,
		Backend:      fb,
		Logger:       logger,
		BackoffMin:   15 * time.Millisecond,
		BackoffMax:   60 * time.Millisecond,
		TickInterval: 40 * time.Millisecond,
		NotifyFn: func(state string) {
			notifyMu.Lock()
			notifications = append(notifications, state)
			notifyMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("agent.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ag.Run(ctx)
	}()

	// Wait for healthy startup & IPC socket readiness.
	waitFor(t, 2*time.Second, func() bool {
		snap, qErr := QueryStatus(context.Background(), sockPath)
		return qErr == nil && snap.Health == "healthy" && snap.PeerCount == 1
	})

	// Check socket permissions (0660).
	sockInfo, err := os.Stat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if sockInfo.Mode().Perm() != 0660 {
		t.Fatalf("expected 0660 socket permissions, got %04o", sockInfo.Mode().Perm())
	}

	// Verify IPC rejects non-GET requests (read-only boundary).
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(c, "unix", sockPath)
			},
		},
	}
	postResp, err := httpClient.Post("http://meshcore.local/v1/status", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed for POST on status socket, got %d", postResp.StatusCode)
	}

	// Invalid reload must preserve last known-good config & healthy tunnel.
	if err := os.WriteFile(cfgPath, []byte(`{"version": 99}`), 0600); err != nil {
		t.Fatal(err)
	}
	ag.TriggerReload()
	waitFor(t, 2*time.Second, func() bool {
		snap := ag.Status()
		return snap.Health == "degraded" && strings.Contains(snap.LastError, "reload failed")
	})
	if snap := ag.Status(); snap.PeerCount != 1 || !snap.Interface.Up {
		t.Fatalf("invalid reload disrupted running tunnel: %+v", snap)
	}

	// Valid reload adds peer2 and returns health to healthy.
	writeCfg(fmt.Sprintf(`[
		{"name":"p1","public_key":%q,"allowed_ips":["10.90.0.2/32"]},
		{"name":"p2","public_key":%q,"allowed_ips":["10.90.0.3/32"]}
	]`, peer1.PublicKey().String(), peer2.PublicKey().String()))
	ag.TriggerReload()
	waitFor(t, 2*time.Second, func() bool {
		snap := ag.Status()
		return snap.Health == "healthy" && snap.PeerCount == 2
	})

	// Simulate transient backend failure -> verify backoff retry & recovery.
	fb.setFail("InspectInterface", errors.New("temporary netlink error"))
	waitFor(t, 2*time.Second, func() bool {
		return ag.Status().ConsecutiveFailures >= 1
	})
	fb.setFail("InspectInterface", nil)
	waitFor(t, 2*time.Second, func() bool {
		snap := ag.Status()
		return snap.Health == "healthy" && snap.ConsecutiveFailures == 0
	})

	// Verify status formatting & secret redaction.
	formatted := FormatStatusText(ag.Status())
	if !strings.Contains(formatted, "Node:          node-a") || !strings.Contains(formatted, "Peers:         2") {
		t.Fatalf("unexpected formatted status:\n%s", formatted)
	}
	if strings.Contains(logBuf.String(), rawPriv) || strings.Contains(formatted, rawPriv) {
		t.Fatalf("private key leaked in logs or status output")
	}

	// Graceful shutdown must NOT delete or bring down mc0.
	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("agent.Run returned error on shutdown: %v", runErr)
	}
	if !fb.isUp("mc0") {
		t.Fatalf("graceful shutdown brought down mc0")
	}

	// After shutdown, QueryStatus must report ErrAgentNotRunning.
	if _, err := QueryStatus(context.Background(), sockPath); !errors.Is(err, ErrAgentNotRunning) {
		t.Fatalf("expected ErrAgentNotRunning after shutdown, got: %v", err)
	}

	notifyMu.Lock()
	joinedNotify := strings.Join(notifications, ",")
	notifyMu.Unlock()
	if !strings.Contains(joinedNotify, "READY=1") || !strings.Contains(joinedNotify, "STOPPING=1") {
		t.Fatalf("expected READY=1 and STOPPING=1 notifications, got: %v", notifications)
	}
}

func TestAgentReadinessOnlyAfterSuccessfulReconcileAndLogLevelReload(t *testing.T) {
	dir := t.TempDir()
	keyPath, _, _ := writeTempPrivateKey(t)
	cfgPath := filepath.Join(dir, "agent.json")

	writeCfg := func(iface, logLevel string) {
		content := fmt.Sprintf(`{
			"version": 1,
			"node": {"name": "node-a"},
			"wireguard": {
				"interface": %q,
				"private_key_file": %q,
				"address": "10.90.0.1/24",
				"listen_port": 51820
			},
			"agent": {
				"reconcile_interval_seconds": 30,
				"handshake_stale_seconds": 180,
				"log_level": %q
			}
		}`, iface, keyPath, logLevel)
		if err := os.WriteFile(cfgPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Reject unmanaged interfaces before daemon startup.
	for _, badIface := range []string{"wg0", "tailscale0", "lo"} {
		writeCfg(badIface, "info")
		if _, err := New(Options{ConfigPath: cfgPath, Backend: newFakeBackend()}); err == nil {
			t.Fatalf("expected agent.New to reject unmanaged interface %q", badIface)
		}
	}

	writeCfg("mc0", "info")
	fb := newFakeBackend()
	fb.setFail("InspectInterface", errors.New("netlink unavailable on startup"))

	var notifyMu sync.Mutex
	var notifications []string
	ag, err := New(Options{
		ConfigPath:   cfgPath,
		Version:      "test-v2",
		Backend:      fb,
		BackoffMin:   15 * time.Millisecond,
		BackoffMax:   40 * time.Millisecond,
		TickInterval: 25 * time.Millisecond,
		NotifyFn: func(state string) {
			notifyMu.Lock()
			notifications = append(notifications, state)
			notifyMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("agent.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ag.Run(ctx)
	}()

	// Wait for failed initial reconcile attempts -> READY=1 must NOT be sent yet.
	waitFor(t, 2*time.Second, func() bool {
		return ag.Status().ConsecutiveFailures >= 2
	})
	notifyMu.Lock()
	for _, n := range notifications {
		if n == "READY=1" {
			notifyMu.Unlock()
			t.Fatalf("READY=1 sent before initial reconciliation succeeded: %v", notifications)
		}
	}
	notifyMu.Unlock()

	// Clear startup error -> READY=1 must now be sent once.
	fb.setFail("InspectInterface", nil)
	waitFor(t, 2*time.Second, func() bool {
		notifyMu.Lock()
		defer notifyMu.Unlock()
		for _, n := range notifications {
			if n == "READY=1" {
				return true
			}
		}
		return false
	})

	// Subsequent failure must NOT emit another READY=1.
	fb.setFail("InspectInterface", errors.New("transient failure"))
	waitFor(t, 2*time.Second, func() bool {
		return ag.Status().ConsecutiveFailures >= 1
	})
	fb.setFail("InspectInterface", nil)
	waitFor(t, 2*time.Second, func() bool {
		return ag.Status().Health == "healthy"
	})

	notifyMu.Lock()
	readyCount := 0
	for _, n := range notifications {
		if n == "READY=1" {
			readyCount++
		}
	}
	notifyMu.Unlock()
	if readyCount != 1 {
		t.Fatalf("expected exactly 1 READY=1 notification across recovery, got %d (%v)", readyCount, notifications)
	}

	// Verify log_level updates dynamically on reload.
	writeCfg("mc0", "debug")
	ag.TriggerReload()
	waitFor(t, 2*time.Second, func() bool {
		return ag.logLevelVar != nil && ag.logLevelVar.Level() == -4 // slog.LevelDebug
	})

	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("agent.Run returned error: %v", runErr)
	}
}

func TestReloadReadinessTransitionsRecoveryAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	keyPath, _, _ := writeTempPrivateKey(t)
	peer1, _ := wgtypes.GeneratePrivateKey()
	peer2, _ := wgtypes.GeneratePrivateKey()
	cfgPath := filepath.Join(dir, "agent.json")

	writeCfg := func(peersJSON string) {
		content := fmt.Sprintf(`{
			"version": 1,
			"node": {"name": "node-a"},
			"wireguard": {
				"interface": "mc0",
				"private_key_file": %q,
				"address": "10.90.0.1/24",
				"listen_port": 51820,
				"peers": %s
			},
			"agent": {
				"reconcile_interval_seconds": 30,
				"handshake_stale_seconds": 180,
				"log_level": "info"
			}
		}`, keyPath, peersJSON)
		if err := os.WriteFile(cfgPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}

	writeCfg("[]")
	fb := newFakeBackend()

	var notifyMu sync.Mutex
	var notifications []string
	countNotify := func(target string) int {
		notifyMu.Lock()
		defer notifyMu.Unlock()
		n := 0
		for _, item := range notifications {
			if item == target {
				n++
			}
		}
		return n
	}

	ag, err := New(Options{
		ConfigPath:   cfgPath,
		Version:      "test-v2",
		Backend:      fb,
		BackoffMin:   15 * time.Millisecond,
		BackoffMax:   40 * time.Millisecond,
		TickInterval: 20 * time.Millisecond,
		NotifyFn: func(state string) {
			notifyMu.Lock()
			notifications = append(notifications, state)
			notifyMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("agent.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- ag.Run(ctx)
	}()

	// 1. Wait for initial READY=1 and verify normal periodic ticks do NOT emit duplicate READY=1.
	waitFor(t, 2*time.Second, func() bool {
		return countNotify("READY=1") == 1
	})
	time.Sleep(80 * time.Millisecond)
	if got := countNotify("READY=1"); got != 1 {
		t.Fatalf("expected exactly 1 READY=1 during normal operation, got %d (%v)", got, notifications)
	}

	// 2. Successful reload emits RELOADING=1 -> READY=1 and clears reloadingPending.
	writeCfg(fmt.Sprintf(`[{"name":"p1","public_key":%q,"allowed_ips":["10.90.0.2/32"]}]`, peer1.PublicKey().String()))
	ag.TriggerReload()
	waitFor(t, 2*time.Second, func() bool {
		return countNotify("RELOADING=1") == 1 && countNotify("READY=1") == 2 && !ag.isReloadingPending()
	})

	// 3. Invalid reload must preserve last-known-good config (1 peer) and must NOT emit RELOADING=1 or READY=1.
	if err := os.WriteFile(cfgPath, []byte(`{"version": 99}`), 0600); err != nil {
		t.Fatal(err)
	}
	ag.TriggerReload()
	waitFor(t, 2*time.Second, func() bool {
		return ag.Status().Health == "degraded" && strings.Contains(ag.Status().LastError, "reload failed")
	})
	if countNotify("RELOADING=1") != 1 || countNotify("READY=1") != 2 || ag.isReloadingPending() {
		t.Fatalf("invalid reload must not announce reload/ready: notifications=%v pending=%v", notifications, ag.isReloadingPending())
	}
	if ag.Status().PeerCount != 1 {
		t.Fatalf("expected last-known-good 1 peer preserved, got %d", ag.Status().PeerCount)
	}

	// 4. Valid reload whose immediate reconciliation fails must retain reloadingPending until recovery tick succeeds.
	fb.setFail("ApplyPeers", errors.New("transient netlink apply error"))
	writeCfg(fmt.Sprintf(`[
		{"name":"p1","public_key":%q,"allowed_ips":["10.90.0.2/32"]},
		{"name":"p2","public_key":%q,"allowed_ips":["10.90.0.3/32"]}
	]`, peer1.PublicKey().String(), peer2.PublicKey().String()))
	ag.TriggerReload()

	waitFor(t, 2*time.Second, func() bool {
		return countNotify("RELOADING=1") == 2 && ag.Status().ConsecutiveFailures >= 1
	})
	if !ag.isReloadingPending() {
		t.Fatalf("expected reloadingPending=true after failed post-reload reconcile")
	}
	if got := countNotify("READY=1"); got != 2 {
		t.Fatalf("READY=1 must not be emitted while post-reload reconcile fails (got %d: %v)", got, notifications)
	}

	// Clear transient failure -> next periodic tick converges, emits READY=1, and clears reloadingPending.
	fb.setFail("ApplyPeers", nil)
	waitFor(t, 2*time.Second, func() bool {
		return countNotify("READY=1") == 3 && !ag.isReloadingPending() && ag.Status().Health == "healthy"
	})

	// Further normal ticks must NOT emit duplicate READY=1.
	time.Sleep(80 * time.Millisecond)
	if got := countNotify("READY=1"); got != 3 {
		t.Fatalf("expected no duplicate READY=1 after recovery, got %d (%v)", got, notifications)
	}

	// 5. Concurrent reload triggers under -race must remain race-free and converge cleanly.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ag.TriggerReload()
		}()
	}
	wg.Wait()
	waitFor(t, 2*time.Second, func() bool {
		return !ag.isReloadingPending() && ag.Status().Health == "healthy" && ag.Status().PeerCount == 2
	})

	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("agent.Run returned error on shutdown: %v", runErr)
	}
	if !fb.isUp("mc0") {
		t.Fatalf("graceful shutdown must preserve mc0")
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", timeout)
}
