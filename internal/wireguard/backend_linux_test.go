//go:build linux

package wireguard

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const testNetnsInterface = "mc-test0"

func TestLinuxBackendInIsolatedNetns(t *testing.T) {
	if os.Getenv("MESHCORE_NETNS_HELPER") == "1" {
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestLinuxBackendNetnsHelper$", "-test.v")
	cmd.Env = append(os.Environ(), "MESHCORE_NETNS_HELPER=1")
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
			strings.Contains(outStr, "invalid argument") ||
			strings.Contains(err.Error(), "operation not permitted") ||
			strings.Contains(err.Error(), "permission denied") {
			t.Skipf("skipping isolated netns test (namespaces unavailable): %v\n%s", err, outStr)
		}
		t.Fatalf("isolated netns helper failed: %v\n%s", err, outStr)
	}
}

func TestLinuxBackendNetnsHelper(t *testing.T) {
	if os.Getenv("MESHCORE_NETNS_HELPER") != "1" {
		return
	}

	ctx := context.Background()
	backend, err := NewLinuxBackend()
	if err != nil {
		t.Fatalf("NewLinuxBackend failed: %v", err)
	}
	defer backend.Close()

	// 1. Inspect non-existent mc-test0.
	if _, err := backend.InspectInterface(ctx, testNetnsInterface); !errors.Is(err, ErrInterfaceNotFound) {
		t.Fatalf("expected ErrInterfaceNotFound, got: %v", err)
	}

	// 2. Create mc-test0 and refuse duplicate creation.
	if err := backend.CreateInterface(ctx, testNetnsInterface, 1420); err != nil {
		t.Fatalf("CreateInterface failed: %v", err)
	}
	if err := backend.CreateInterface(ctx, testNetnsInterface, 1420); !errors.Is(err, ErrInterfaceAlreadyExists) {
		t.Fatalf("expected ErrInterfaceAlreadyExists, got: %v", err)
	}

	// 3. Assign IPv4 and IPv6 addresses idempotently.
	v4 := netip.MustParsePrefix("10.99.0.1/24")
	v6 := netip.MustParsePrefix("fd00:99::1/64")
	if err := backend.AssignAddresses(ctx, testNetnsInterface, []netip.Prefix{v4, v6}); err != nil {
		t.Fatalf("AssignAddresses failed: %v", err)
	}
	if err := backend.AssignAddresses(ctx, testNetnsInterface, []netip.Prefix{v4, v6}); err != nil {
		t.Fatalf("idempotent AssignAddresses failed: %v", err)
	}

	// 4. Bring interface UP.
	if err := backend.SetInterfaceUp(ctx, testNetnsInterface); err != nil {
		t.Fatalf("SetInterfaceUp failed: %v", err)
	}

	// 5. Load private key securely and configure WireGuard device.
	priv, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "private.key")
	if err := os.WriteFile(keyPath, []byte(priv.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loadedKey, err := LoadPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadPrivateKey failed: %v", err)
	}
	if err := backend.ConfigureDevice(ctx, testNetnsInterface, DeviceConfig{
		PrivateKey: &loadedKey,
		ListenPort: 51821,
	}); err != nil {
		t.Fatalf("ConfigureDevice failed: %v", err)
	}

	state, err := backend.InspectInterface(ctx, testNetnsInterface)
	if err != nil {
		t.Fatalf("InspectInterface failed: %v", err)
	}
	if !state.Exists || !state.IsWireGuard || !state.Managed || !state.Up || state.ListenPort != 51821 || state.PublicKey != loadedKey.PublicKey() {
		t.Fatalf("unexpected interface state: %+v", state)
	}
	initialIndex := state.Index

	// 6. Add two peers, then update peer1 and remove peer2 without resetting interface.
	p1Key, _ := wgtypes.GeneratePrivateKey()
	p2Key, _ := wgtypes.GeneratePrivateKey()
	ka := 25
	if err := backend.ApplyPeers(ctx, testNetnsInterface, []PeerSpec{
		{
			PublicKey:                  p1Key.PublicKey().String(),
			Endpoint:                   "192.0.2.10:51820",
			AllowedIPs:                 []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
			PersistentKeepaliveSeconds: &ka,
		},
		{
			PublicKey:  p2Key.PublicKey().String(),
			Endpoint:   "192.0.2.11:51820",
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")},
		},
	}, nil); err != nil {
		t.Fatalf("ApplyPeers add failed: %v", err)
	}

	peers, err := backend.ListPeers(ctx, testNetnsInterface)
	if err != nil || len(peers) != 2 {
		t.Fatalf("expected 2 peers, got %d (err=%v)", len(peers), err)
	}

	kaUpdated := 30
	if err := backend.ApplyPeers(ctx, testNetnsInterface, []PeerSpec{
		{
			PublicKey:                  p1Key.PublicKey().String(),
			Endpoint:                   "192.0.2.12:51820",
			AllowedIPs:                 []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
			PersistentKeepaliveSeconds: &kaUpdated,
		},
	}, []string{p2Key.PublicKey().String()}); err != nil {
		t.Fatalf("ApplyPeers update/remove failed: %v", err)
	}

	peers, err = backend.ListPeers(ctx, testNetnsInterface)
	if err != nil || len(peers) != 1 {
		t.Fatalf("expected 1 peer after removal, got %d (err=%v)", len(peers), err)
	}
	if peers[0].PublicKey != p1Key.PublicKey().String() || peers[0].Endpoint != "192.0.2.12:51820" || peers[0].PersistentKeepaliveSeconds != 30 {
		t.Fatalf("unexpected updated peer state: %+v", peers[0])
	}

	stateAfter, err := backend.InspectInterface(ctx, testNetnsInterface)
	if err != nil {
		t.Fatal(err)
	}
	if stateAfter.Index != initialIndex || !stateAfter.Up {
		t.Fatalf("interface was unexpectedly reset or brought down: %+v", stateAfter)
	}

	// 7. Reserved host names must be refused before inspecting/modifying kernel links.
	if err := backend.SetInterfaceUp(ctx, "wg0"); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch on wg0, got: %v", err)
	}

	// 8. Unauthorized delete refused; authorized delete succeeds.
	if err := backend.DeleteInterface(ctx, testNetnsInterface, DeleteOptions{Authorized: false}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on unauthorized delete, got: %v", err)
	}
	if err := backend.DeleteInterface(ctx, testNetnsInterface, DeleteOptions{Authorized: true}); err != nil {
		t.Fatalf("authorized DeleteInterface failed: %v", err)
	}
	if _, err := backend.InspectInterface(ctx, testNetnsInterface); !errors.Is(err, ErrInterfaceNotFound) {
		t.Fatalf("expected ErrInterfaceNotFound after delete, got: %v", err)
	}

	// 9. Ownership safeguard: unmanaged WireGuard link named mc-test0 without MeshCore alias must be refused.
	unmanagedWG := &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: testNetnsInterface}}
	if err := netlink.LinkAdd(unmanagedWG); err != nil {
		t.Fatalf("failed to create unmanaged test wireguard link: %v", err)
	}
	if err := backend.SetInterfaceUp(ctx, testNetnsInterface); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch on unmanaged %s, got: %v", testNetnsInterface, err)
	}
	if err := backend.DeleteInterface(ctx, testNetnsInterface, DeleteOptions{Authorized: true}); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch deleting unmanaged %s, got: %v", testNetnsInterface, err)
	}
	_ = netlink.LinkDel(unmanagedWG)

	// 10. Non-WireGuard link named mc-test0 must be refused.
	dummyLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: testNetnsInterface}}
	if err := netlink.LinkAdd(dummyLink); err != nil {
		t.Fatalf("failed to create dummy link: %v", err)
	}
	if err := backend.SetInterfaceUp(ctx, testNetnsInterface); !errors.Is(err, ErrInterfaceNotWireGuard) {
		t.Fatalf("expected ErrInterfaceNotWireGuard on dummy link, got: %v", err)
	}
}

type failingAliasNetlink struct {
	added    bool
	deleted  bool
	link     netlink.Link
	aliasErr error
}

func (f *failingAliasNetlink) LinkByName(name string) (netlink.Link, error) {
	if !f.added {
		return nil, netlink.LinkNotFoundError{}
	}
	return f.link, nil
}

func (f *failingAliasNetlink) LinkAdd(link netlink.Link) error {
	f.added = true
	// Simulate kernel creating link without preserving Alias so LinkSetAlias is invoked.
	f.link = &netlink.Wireguard{LinkAttrs: netlink.LinkAttrs{Name: link.Attrs().Name, MTU: link.Attrs().MTU}}
	return nil
}

func (f *failingAliasNetlink) LinkSetAlias(_ netlink.Link, _ string) error {
	return f.aliasErr
}

func (f *failingAliasNetlink) LinkDel(_ netlink.Link) error {
	f.deleted = true
	f.added = false
	return nil
}

func TestCreateManagedWireGuardLinkRollsBackOnAliasFailure(t *testing.T) {
	nl := &failingAliasNetlink{aliasErr: errors.New("alias unsupported")}
	err := createManagedWireGuardLink(nl, "mc0", 1420)
	if err == nil {
		t.Fatal("expected error when LinkSetAlias fails")
	}
	if !nl.deleted {
		t.Fatal("expected LinkDel rollback when LinkSetAlias fails")
	}
}
