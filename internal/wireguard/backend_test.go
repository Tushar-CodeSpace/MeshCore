package wireguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestValidateInterfaceName(t *testing.T) {
	valid := []string{"mc0", "mc-test0"}
	for _, name := range valid {
		if err := ValidateInterfaceName(name); err != nil {
			t.Fatalf("expected valid interface name %q, got error: %v", name, err)
		}
	}

	invalid := []struct {
		name string
		want error
	}{
		{"", ErrInvalidInterfaceName},
		{".", ErrInvalidInterfaceName},
		{"..", ErrInvalidInterfaceName},
		{"wg0", ErrOwnershipMismatch},
		{"tailscale0", ErrOwnershipMismatch},
		{"lo", ErrOwnershipMismatch},
		{"eth0", ErrOwnershipMismatch},
		{"mc1", ErrOwnershipMismatch},
		{"-mc0", ErrInvalidInterfaceName},
		{"mc0;rm", ErrInvalidInterfaceName},
		{"mc0/../../etc", ErrInvalidInterfaceName},
		{"interface-name-too-long", ErrInvalidInterfaceName},
	}
	for _, tc := range invalid {
		err := ValidateInterfaceName(tc.name)
		if !errors.Is(err, tc.want) {
			t.Fatalf("ValidateInterfaceName(%q): expected %v, got %v", tc.name, tc.want, err)
		}
	}
}

func TestLoadPrivateKeySecurityAndRedaction(t *testing.T) {
	dir := t.TempDir()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	rawKey := k.String()
	expectedPub := k.PublicKey().String()

	keyPath := filepath.Join(dir, "private.key")
	if err := os.WriteFile(keyPath, []byte(rawKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadPrivateKey(keyPath)
	if err != nil {
		t.Fatalf("expected valid 0600 key to load, got: %v", err)
	}
	if loaded.PublicKey() != expectedPub {
		t.Fatalf("expected public key %q, got %q", expectedPub, loaded.PublicKey())
	}

	// Verify redaction in fmt, text marshaling, and slog.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("loaded key", "key", loaded)
	marshaled, _ := loaded.MarshalText()
	formatted := fmt.Sprintf("%s %#v %s", loaded, loaded, string(marshaled))

	if strings.Contains(formatted, rawKey) || strings.Contains(logBuf.String(), rawKey) {
		t.Fatalf("private key leaked in formatted/logged output")
	}
	if !strings.Contains(logBuf.String(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in log output, got %s", logBuf.String())
	}

	// Reject permissive permissions (0640 / 0644) and special bits (04600, 02600, 01600).
	for _, badMode := range []os.FileMode{
		0640,
		0644,
		0600 | os.ModeSetuid,
		0600 | os.ModeSetgid,
		0600 | os.ModeSticky,
	} {
		if err := os.Chmod(keyPath, badMode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPrivateKey(keyPath); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied for mode %v, got: %v", badMode, err)
		}
	}
	_ = os.Chmod(keyPath, 0600)

	// Reject symlink.
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(linkPath); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for symlink key, got: %v", err)
	}

	// Reject directory.
	if _, err := LoadPrivateKey(dir); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for directory path, got: %v", err)
	}

	// Reject invalid key contents without echoing secret-like data.
	badKeyPath := filepath.Join(dir, "bad.key")
	badSentinel := "bad-secret-value-do-not-echo"
	if err := os.WriteFile(badKeyPath, []byte(badSentinel+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadPrivateKey(badKeyPath)
	if !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for invalid key content, got: %v", err)
	}
	if strings.Contains(err.Error(), badSentinel) {
		t.Fatalf("error echoed invalid key content: %v", err)
	}

	// Reject all-zero key.
	zeroPath := filepath.Join(dir, "zero.key")
	zeroB64 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := os.WriteFile(zeroPath, []byte(zeroB64+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(zeroPath); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for all-zero key, got: %v", err)
	}
}

func TestToWireGuardPeerConfigs(t *testing.T) {
	k1, _ := wgtypes.GeneratePrivateKey()
	k2, _ := wgtypes.GeneratePrivateKey()
	keepalive := 25

	cfgs, err := ToWireGuardPeerConfigs([]PeerSpec{
		{
			PublicKey:                  k1.PublicKey().String(),
			Endpoint:                   "192.168.5.249:51820",
			AllowedIPs:                 []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")},
			PersistentKeepaliveSeconds: &keepalive,
		},
	}, []string{k2.PublicKey().String()})
	if err != nil {
		t.Fatalf("unexpected error converting peers: %v", err)
	}
	if len(cfgs) != 2 {
		t.Fatalf("expected 2 peer configs (1 remove, 1 add), got %d", len(cfgs))
	}
	if !cfgs[0].Remove {
		t.Fatalf("expected first entry to be removal")
	}
	if cfgs[1].Endpoint == nil || cfgs[1].Endpoint.Port != 51820 || !cfgs[1].ReplaceAllowedIPs {
		t.Fatalf("unexpected converted peer config: %+v", cfgs[1])
	}

	// Default route must be rejected.
	_, err = ToWireGuardPeerConfigs([]PeerSpec{
		{
			PublicKey:  k1.PublicKey().String(),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		},
	}, nil)
	if !errors.Is(err, ErrInvalidPeerConfig) {
		t.Fatalf("expected ErrInvalidPeerConfig for default route, got: %v", err)
	}

	// Non-digit port (+51820) must be rejected.
	_, err = ToWireGuardPeerConfigs([]PeerSpec{
		{
			PublicKey:  k1.PublicKey().String(),
			Endpoint:   "192.168.5.249:+51820",
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")},
		},
	}, nil)
	if !errors.Is(err, ErrInvalidPeerConfig) {
		t.Fatalf("expected ErrInvalidPeerConfig for +51820 endpoint, got: %v", err)
	}

	// Canceled context must abort DNS hostname endpoint resolution cleanly.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = ToWireGuardPeerConfigsWithContext(canceledCtx, []PeerSpec{
		{
			PublicKey:  k1.PublicKey().String(),
			Endpoint:   "peer.example.invalid:51820",
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")},
		},
	}, nil)
	if !errors.Is(err, ErrInvalidPeerConfig) {
		t.Fatalf("expected ErrInvalidPeerConfig on canceled DNS resolution, got: %v", err)
	}
}

// mockBackend provides an in-memory Backend for deterministic unit tests.
type mockBackend struct {
	ifaces map[string]*mockIface
}

type mockIface struct {
	state InterfaceState
	peers map[string]PeerState
}

func newMockBackend() *mockBackend {
	return &mockBackend{ifaces: make(map[string]*mockIface)}
}

func (m *mockBackend) Close() error { return nil }

func (m *mockBackend) InspectInterface(_ context.Context, iface string) (InterfaceState, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return InterfaceState{}, err
	}
	entry, ok := m.ifaces[iface]
	if !ok {
		return InterfaceState{Name: iface, Exists: false}, wrapBackendErr("inspect_interface", iface, ErrInterfaceNotFound, "", nil)
	}
	return entry.state, nil
}

func (m *mockBackend) CreateInterface(_ context.Context, iface string, mtu int) error {
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	if _, ok := m.ifaces[iface]; ok {
		return wrapBackendErr("create_interface", iface, ErrInterfaceAlreadyExists, "", nil)
	}
	if mtu == 0 {
		mtu = 1420
	}
	m.ifaces[iface] = &mockIface{
		state: InterfaceState{
			Name:        iface,
			Index:       len(m.ifaces) + 1,
			Exists:      true,
			IsWireGuard: true,
			Managed:     true,
			Alias:       DefaultManagedAlias,
			MTU:         mtu,
		},
		peers: make(map[string]PeerState),
	}
	return nil
}

func (m *mockBackend) requireOwned(op, iface string) (*mockIface, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return nil, err
	}
	entry, ok := m.ifaces[iface]
	if !ok {
		return nil, wrapBackendErr(op, iface, ErrInterfaceNotFound, "", nil)
	}
	if !entry.state.IsWireGuard {
		return nil, wrapBackendErr(op, iface, ErrInterfaceNotWireGuard, "", nil)
	}
	if !entry.state.Managed || !IsManagedAlias(entry.state.Alias) {
		return nil, wrapBackendErr(op, iface, ErrOwnershipMismatch, "", nil)
	}
	return entry, nil
}

func (m *mockBackend) SetInterfaceMTU(_ context.Context, iface string, mtu int) error {
	if mtu < 1280 || mtu > 65535 {
		return wrapBackendErr("set_interface_mtu", iface, ErrNetlink, "invalid mtu", nil)
	}
	entry, err := m.requireOwned("set_interface_mtu", iface)
	if err != nil {
		return err
	}
	entry.state.MTU = mtu
	return nil
}

func (m *mockBackend) AssignAddresses(_ context.Context, iface string, addrs []netip.Prefix) error {
	entry, err := m.requireOwned("assign_addresses", iface)
	if err != nil {
		return err
	}
	for _, a := range addrs {
		found := false
		for _, existing := range entry.state.Addresses {
			if existing == a {
				found = true
				break
			}
		}
		if !found {
			entry.state.Addresses = append(entry.state.Addresses, a)
		}
	}
	return nil
}

func (m *mockBackend) SetInterfaceUp(_ context.Context, iface string) error {
	entry, err := m.requireOwned("set_interface_up", iface)
	if err != nil {
		return err
	}
	entry.state.Up = true
	return nil
}

func (m *mockBackend) ConfigureDevice(_ context.Context, iface string, cfg DeviceConfig) error {
	entry, err := m.requireOwned("configure_device", iface)
	if err != nil {
		return err
	}
	if cfg.PrivateKey != nil {
		entry.state.PublicKey = cfg.PrivateKey.PublicKey()
	}
	if cfg.ListenPort > 0 {
		entry.state.ListenPort = cfg.ListenPort
	}
	return nil
}

func (m *mockBackend) ApplyPeers(_ context.Context, iface string, peers []PeerSpec, removeKeys []string) error {
	entry, err := m.requireOwned("apply_peers", iface)
	if err != nil {
		return err
	}
	if _, err := ToWireGuardPeerConfigs(peers, removeKeys); err != nil {
		return wrapBackendErr("apply_peers", iface, ErrInvalidPeerConfig, "", err)
	}
	for _, rm := range removeKeys {
		delete(entry.peers, rm)
	}
	for _, p := range peers {
		ka := 0
		if p.PersistentKeepaliveSeconds != nil {
			ka = *p.PersistentKeepaliveSeconds
		}
		entry.peers[p.PublicKey] = PeerState{
			PublicKey:                  p.PublicKey,
			Endpoint:                   p.Endpoint,
			AllowedIPs:                 append([]netip.Prefix(nil), p.AllowedIPs...),
			PersistentKeepaliveSeconds: ka,
		}
	}
	return nil
}

func (m *mockBackend) ListPeers(_ context.Context, iface string) ([]PeerState, error) {
	entry, err := m.requireOwned("list_peers", iface)
	if err != nil {
		return nil, err
	}
	out := make([]PeerState, 0, len(entry.peers))
	for _, p := range entry.peers {
		out = append(out, p)
	}
	return out, nil
}

func (m *mockBackend) DeleteInterface(_ context.Context, iface string, opts DeleteOptions) error {
	if !opts.Authorized {
		return wrapBackendErr("delete_interface", iface, ErrPermissionDenied, "", nil)
	}
	if _, err := m.requireOwned("delete_interface", iface); err != nil {
		return err
	}
	delete(m.ifaces, iface)
	return nil
}

func TestMockBackendLifecycleAndSafeguards(t *testing.T) {
	ctx := context.Background()
	var b Backend = newMockBackend()
	defer b.Close()

	// wg0 and tailscale0 must always be refused.
	for _, reserved := range []string{"wg0", "tailscale0", "lo"} {
		if err := b.CreateInterface(ctx, reserved, 1420); !errors.Is(err, ErrOwnershipMismatch) {
			t.Fatalf("expected ErrOwnershipMismatch for %q, got: %v", reserved, err)
		}
	}

	if err := b.CreateInterface(ctx, DefaultInterface, 1420); err != nil {
		t.Fatalf("create mc0 failed: %v", err)
	}
	if err := b.CreateInterface(ctx, DefaultInterface, 1420); !errors.Is(err, ErrInterfaceAlreadyExists) {
		t.Fatalf("expected ErrInterfaceAlreadyExists, got: %v", err)
	}

	// Unmanaged mc-test0 injected directly without MeshCore alias cannot be modified.
	mb := b.(*mockBackend)
	mb.ifaces["mc-test0"] = &mockIface{
		state: InterfaceState{Name: "mc-test0", Exists: true, IsWireGuard: true, Managed: false, Alias: ""},
		peers: make(map[string]PeerState),
	}
	if err := b.SetInterfaceUp(ctx, "mc-test0"); !errors.Is(err, ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch on unmanaged mc-test0, got: %v", err)
	}
	delete(mb.ifaces, "mc-test0")

	// Non-WireGuard interface named mc-test0 cannot be configured.
	mb.ifaces["mc-test0"] = &mockIface{
		state: InterfaceState{Name: "mc-test0", Exists: true, IsWireGuard: false},
	}
	if err := b.SetInterfaceUp(ctx, "mc-test0"); !errors.Is(err, ErrInterfaceNotWireGuard) {
		t.Fatalf("expected ErrInterfaceNotWireGuard on non-wg mc-test0, got: %v", err)
	}
	delete(mb.ifaces, "mc-test0")

	// Unauthorized delete must be rejected.
	if err := b.DeleteInterface(ctx, DefaultInterface, DeleteOptions{Authorized: false}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied on unauthorized delete, got: %v", err)
	}

	// Configure peers and update selectively without removing other peer.
	k1, _ := wgtypes.GeneratePrivateKey()
	k2, _ := wgtypes.GeneratePrivateKey()
	if err := b.ApplyPeers(ctx, DefaultInterface, []PeerSpec{
		{PublicKey: k1.PublicKey().String(), Endpoint: "192.168.5.104:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.1/32")}},
		{PublicKey: k2.PublicKey().String(), Endpoint: "192.168.5.249:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")}},
	}, nil); err != nil {
		t.Fatalf("apply peers failed: %v", err)
	}
	if err := b.ApplyPeers(ctx, DefaultInterface, nil, []string{k1.PublicKey().String()}); err != nil {
		t.Fatalf("remove peer failed: %v", err)
	}
	peers, err := b.ListPeers(ctx, DefaultInterface)
	if err != nil {
		t.Fatalf("list peers failed: %v", err)
	}
	if len(peers) != 1 || peers[0].PublicKey != k2.PublicKey().String() {
		t.Fatalf("expected only peer k2 to remain, got: %+v", peers)
	}

	if err := b.DeleteInterface(ctx, DefaultInterface, DeleteOptions{Authorized: true}); err != nil {
		t.Fatalf("authorized delete failed: %v", err)
	}
}
