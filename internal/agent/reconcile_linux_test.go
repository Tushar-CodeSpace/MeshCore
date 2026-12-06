//go:build linux

package agent

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Tushar-CodeSpace/MeshCore/internal/config"
	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestReconcilerInIsolatedNetns(t *testing.T) {
	if os.Getenv("MESHCORE_AGENT_NETNS_HELPER") == "1" {
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestReconcilerNetnsHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "MESHCORE_AGENT_NETNS_HELPER=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
	}

	out, err := cmd.CombinedOutput()
	if err != nil {
		outStr := string(out)
		if strings.Contains(outStr, "operation not permitted") ||
			strings.Contains(outStr, "permission denied") ||
			strings.Contains(outStr, "invalid argument") {
			t.Skipf("skipping isolated netns reconciler test: %v\n%s", err, outStr)
		}
		t.Fatalf("isolated netns reconciler helper failed: %v\n%s", err, outStr)
	}
}

func TestReconcilerNetnsHelper(t *testing.T) {
	if os.Getenv("MESHCORE_AGENT_NETNS_HELPER") != "1" {
		return
	}

	ctx := context.Background()
	backend, err := wireguard.NewLinuxBackend()
	if err != nil {
		t.Fatalf("NewLinuxBackend failed: %v", err)
	}
	defer backend.Close()

	priv, _ := wgtypes.GeneratePrivateKey()
	peerKey, _ := wgtypes.GeneratePrivateKey()
	keyPath := filepath.Join(t.TempDir(), "private.key")
	if err := os.WriteFile(keyPath, []byte(priv.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	mtu := 1420
	ka := 25
	cfg := config.Config{
		Version: 1,
		Node:    config.NodeConfig{Name: "node-test"},
		WireGuard: config.WireGuardConfig{
			Interface:      "mc-test0",
			PrivateKeyFile: keyPath,
			Address:        "10.99.0.1/24",
			ListenPort:     51822,
			MTU:            &mtu,
			Peers: []config.PeerConfig{
				{
					PublicKey:           peerKey.PublicKey().String(),
					Endpoint:            "192.0.2.10:51820",
					AllowedIPs:          []string{"10.99.0.2/32"},
					PersistentKeepalive: &ka,
				},
			},
		},
	}

	desired, err := NewDesiredState(cfg)
	if err != nil {
		t.Fatal(err)
	}

	rec := NewReconciler(backend, nil)
	rep1, err := rec.Reconcile(ctx, desired)
	if err != nil {
		t.Fatalf("first Reconcile in netns failed: %v", err)
	}
	if !rep1.Converged || !rep1.Actual.Interface.Up || rep1.Actual.Interface.ListenPort != 51822 {
		t.Fatalf("unexpected post-reconcile state: %+v", rep1.Actual)
	}
	initialIdx := rep1.Actual.Interface.Index

	// Second reconcile must be idempotent no-op.
	rep2, err := rec.Reconcile(ctx, desired)
	if err != nil {
		t.Fatalf("second Reconcile in netns failed: %v", err)
	}
	if !rep2.Plan.IsNoOp() {
		t.Fatalf("expected idempotent no-op plan, got %d ops", rep2.OperationsCount)
	}

	// Simulate link down drift and verify recovery preserves interface index and peers.
	link, err := netlink.LinkByName("mc-test0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatal(err)
	}

	rep3, err := rec.Reconcile(ctx, desired)
	if err != nil {
		t.Fatalf("drift recovery Reconcile failed: %v", err)
	}
	if !rep3.ApplyResult.InterfaceActivated || rep3.ApplyResult.InterfaceCreated || rep3.Actual.Interface.Index != initialIdx {
		t.Fatalf("expected in-place activation without recreate, got: %+v", rep3.ApplyResult)
	}
	if len(rep3.Actual.Peers) != 1 || rep3.Actual.Peers[0].AllowedIPs[0] != netip.MustParsePrefix("10.99.0.2/32") {
		t.Fatalf("expected peer preserved after recovery, got: %+v", rep3.Actual.Peers)
	}
}
