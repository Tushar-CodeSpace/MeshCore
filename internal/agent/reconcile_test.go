package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Tushar-CodeSpace/MeshCore/internal/config"
	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type fakeBackend struct {
	mu             sync.Mutex
	ifaces         map[string]*fakeIface
	calls          []string
	failOn         map[string]error
	deleteCalledOn []string
	resolveEp      func(string) string
}

type fakeIface struct {
	state wireguard.InterfaceState
	peers map[string]wireguard.PeerState
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		ifaces: make(map[string]*fakeIface),
		failOn: make(map[string]error),
	}
}

func (f *fakeBackend) Close() error { return nil }

func (f *fakeBackend) setFail(op string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		delete(f.failOn, op)
	} else {
		f.failOn[op] = err
	}
}

func (f *fakeBackend) isUp(iface string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.ifaces[iface]
	return ok && e.state.Up
}

func (f *fakeBackend) InspectInterface(_ context.Context, iface string) (wireguard.InterfaceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "InspectInterface")
	if err := f.failOn["InspectInterface"]; err != nil {
		return wireguard.InterfaceState{}, err
	}
	entry, ok := f.ifaces[iface]
	if !ok {
		return wireguard.InterfaceState{Name: iface, Exists: false}, wireguard.ErrInterfaceNotFound
	}
	cp := entry.state
	cp.Addresses = append([]netip.Prefix(nil), entry.state.Addresses...)
	return cp, nil
}

func (f *fakeBackend) CreateInterface(_ context.Context, iface string, mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "CreateInterface")
	if err := f.failOn["CreateInterface"]; err != nil {
		return err
	}
	if _, ok := f.ifaces[iface]; ok {
		return wireguard.ErrInterfaceAlreadyExists
	}
	if mtu == 0 {
		mtu = 1420
	}
	f.ifaces[iface] = &fakeIface{
		state: wireguard.InterfaceState{
			Name:        iface,
			Index:       10,
			Exists:      true,
			IsWireGuard: true,
			Managed:     true,
			Alias:       wireguard.DefaultManagedAlias,
			MTU:         mtu,
		},
		peers: make(map[string]wireguard.PeerState),
	}
	return nil
}

func (f *fakeBackend) SetInterfaceMTU(_ context.Context, iface string, mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "SetInterfaceMTU")
	if err := f.failOn["SetInterfaceMTU"]; err != nil {
		return err
	}
	f.ifaces[iface].state.MTU = mtu
	return nil
}

func (f *fakeBackend) AssignAddresses(_ context.Context, iface string, addrs []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "AssignAddresses")
	if err := f.failOn["AssignAddresses"]; err != nil {
		return err
	}
	entry := f.ifaces[iface]
	for _, a := range addrs {
		entry.state.Addresses = append(entry.state.Addresses, a)
	}
	return nil
}

func (f *fakeBackend) SetInterfaceUp(_ context.Context, iface string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "SetInterfaceUp")
	if err := f.failOn["SetInterfaceUp"]; err != nil {
		return err
	}
	f.ifaces[iface].state.Up = true
	return nil
}

func (f *fakeBackend) ConfigureDevice(_ context.Context, iface string, cfg wireguard.DeviceConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ConfigureDevice")
	if err := f.failOn["ConfigureDevice"]; err != nil {
		return err
	}
	entry := f.ifaces[iface]
	if cfg.PrivateKey != nil {
		entry.state.PublicKey = cfg.PrivateKey.PublicKey()
	}
	if cfg.ListenPort > 0 {
		entry.state.ListenPort = cfg.ListenPort
	}
	return nil
}

func (f *fakeBackend) ApplyPeers(_ context.Context, iface string, peers []wireguard.PeerSpec, removeKeys []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ApplyPeers")
	if len(removeKeys) > 0 {
		f.deleteCalledOn = append(f.deleteCalledOn, removeKeys...)
	}
	if err := f.failOn["ApplyPeers"]; err != nil {
		return err
	}
	entry := f.ifaces[iface]
	for _, p := range peers {
		ka := 0
		if p.PersistentKeepaliveSeconds != nil {
			ka = *p.PersistentKeepaliveSeconds
		}
		ep := p.Endpoint
		if f.resolveEp != nil && ep != "" {
			ep = f.resolveEp(ep)
		}
		entry.peers[p.PublicKey] = wireguard.PeerState{
			PublicKey:                  p.PublicKey,
			Endpoint:                   ep,
			AllowedIPs:                 append([]netip.Prefix(nil), p.AllowedIPs...),
			PersistentKeepaliveSeconds: ka,
		}
	}
	return nil
}

func (f *fakeBackend) ListPeers(_ context.Context, iface string) ([]wireguard.PeerState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ListPeers")
	if err := f.failOn["ListPeers"]; err != nil {
		return nil, err
	}
	entry := f.ifaces[iface]
	out := make([]wireguard.PeerState, 0, len(entry.peers))
	for _, p := range entry.peers {
		out = append(out, p)
	}
	return out, nil
}

func (f *fakeBackend) DeleteInterface(_ context.Context, _ string, _ wireguard.DeleteOptions) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "DeleteInterface")
	return nil
}

func writeTempPrivateKey(t *testing.T) (string, string, string) {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private.key")
	if err := os.WriteFile(path, []byte(k.String()+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path, k.String(), k.PublicKey().String()
}

func TestDesiredStateCanonicalAndSecretFree(t *testing.T) {
	keyPath, rawPriv, _ := writeTempPrivateKey(t)
	p1, _ := wgtypes.GeneratePrivateKey()
	p2, _ := wgtypes.GeneratePrivateKey()
	ka := 25

	cfg := config.Config{
		Version: 1,
		Node:    config.NodeConfig{Name: "node-a"},
		WireGuard: config.WireGuardConfig{
			Interface:      "mc0",
			PrivateKeyFile: keyPath,
			Address:        "10.90.0.1/24",
			ListenPort:     51820,
			Peers: []config.PeerConfig{
				{
					PublicKey:           p2.PublicKey().String(),
					AllowedIPs:          []string{"10.90.0.3/32", "10.90.0.2/32"},
					PersistentKeepalive: &ka,
				},
				{
					PublicKey:  p1.PublicKey().String(),
					AllowedIPs: []string{"10.90.0.4/32"},
				},
			},
		},
	}

	ds, err := NewDesiredState(cfg)
	if err != nil {
		t.Fatalf("NewDesiredState failed: %v", err)
	}
	if len(ds.Peers) != 2 || ds.Peers[0].PublicKey > ds.Peers[1].PublicKey {
		t.Fatalf("expected peers sorted canonically by PublicKey")
	}
	if strings.Contains(fmt.Sprintf("%+v", ds), rawPriv) {
		t.Fatalf("DesiredState exposed private key bytes")
	}
}

func TestReconcilerConvergenceIdempotencyAndPreservation(t *testing.T) {
	ctx := context.Background()
	keyPath, rawPriv, _ := writeTempPrivateKey(t)
	p1, _ := wgtypes.GeneratePrivateKey()
	p2, _ := wgtypes.GeneratePrivateKey()
	unknownPeer, _ := wgtypes.GeneratePrivateKey()

	ka := 25
	mtu := 1420
	cfg := config.Config{
		Version: 1,
		Node:    config.NodeConfig{Name: "node-a"},
		WireGuard: config.WireGuardConfig{
			Interface:      "mc0",
			PrivateKeyFile: keyPath,
			Address:        "10.90.0.1/24",
			ListenPort:     51820,
			MTU:            &mtu,
			Peers: []config.PeerConfig{
				{
					PublicKey:           p1.PublicKey().String(),
					Endpoint:            "192.168.5.249:51820",
					AllowedIPs:          []string{"10.90.0.2/32"},
					PersistentKeepalive: &ka,
				},
				{
					PublicKey:  p2.PublicKey().String(),
					Endpoint:   "192.168.5.250:51820",
					AllowedIPs: []string{"10.90.0.3/32"},
				},
			},
		},
	}

	desired, err := NewDesiredState(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	fb := newFakeBackend()
	rec := NewReconciler(fb, logger)

	// 1. Initial reconcile creates mc0, assigns address, configures device, activates, adds peers.
	rep, err := rec.Reconcile(ctx, desired)
	if err != nil {
		t.Fatalf("initial Reconcile failed: %v", err)
	}
	if !rep.Converged || !rep.VerificationPass || !rep.ApplyResult.InterfaceCreated {
		t.Fatalf("expected full initial convergence, got: %+v", rep)
	}
	if strings.Contains(logBuf.String(), rawPriv) {
		t.Fatalf("private key leaked into logs")
	}

	// 2. Second reconcile with reversed peer ordering must be a pure no-op.
	fb.calls = nil
	cfgReversed := cfg
	cfgReversed.WireGuard.Peers = []config.PeerConfig{cfg.WireGuard.Peers[1], cfg.WireGuard.Peers[0]}
	desiredReversed, err := NewDesiredState(cfgReversed)
	if err != nil {
		t.Fatal(err)
	}
	rep2, err := rec.Reconcile(ctx, desiredReversed)
	if err != nil {
		t.Fatalf("idempotent Reconcile failed: %v", err)
	}
	if !rep2.Plan.IsNoOp() || rep2.OperationsCount != 0 {
		t.Fatalf("expected no-op plan on unchanged state, got %d ops", rep2.OperationsCount)
	}
	for _, c := range fb.calls {
		if c != "InspectInterface" && c != "ListPeers" {
			t.Fatalf("unexpected mutating call %q during idempotent reconcile", c)
		}
	}

	// 3. Inject an unknown peer and mutate only p1 endpoint; p2 and unknownPeer must be preserved.
	fb.ifaces["mc0"].peers[unknownPeer.PublicKey().String()] = wireguard.PeerState{
		PublicKey:  unknownPeer.PublicKey().String(),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.99/32")},
	}
	cfgUpdated := cfg
	cfgUpdated.WireGuard.Peers[0].Endpoint = "192.168.5.248:51820"
	desiredUpdated, err := NewDesiredState(cfgUpdated)
	if err != nil {
		t.Fatal(err)
	}
	rep3, err := rec.Reconcile(ctx, desiredUpdated)
	if err != nil {
		t.Fatalf("update Reconcile failed: %v", err)
	}
	if len(rep3.Plan.UpsertPeers) != 1 || rep3.Plan.UpsertPeers[0].PublicKey != p1.PublicKey().String() {
		t.Fatalf("expected only p1 to be updated, got: %+v", rep3.Plan.UpsertPeers)
	}
	if rep3.PreservedPeers != 1 || rep3.UnknownPeers != 1 {
		t.Fatalf("expected 1 preserved and 1 unknown peer, got preserved=%d unknown=%d", rep3.PreservedPeers, rep3.UnknownPeers)
	}
	if len(fb.deleteCalledOn) != 0 {
		t.Fatalf("unknown peers must never be deleted, got: %v", fb.deleteCalledOn)
	}
	if _, stillExists := fb.ifaces["mc0"].peers[unknownPeer.PublicKey().String()]; !stillExists {
		t.Fatalf("unknown peer disappeared from backend")
	}

	// 4. Interface drift: bring link down + wrong MTU -> recovers without recreating interface.
	fb.ifaces["mc0"].state.Up = false
	fb.ifaces["mc0"].state.MTU = 1300
	rep4, err := rec.Reconcile(ctx, desiredUpdated)
	if err != nil {
		t.Fatalf("drift Reconcile failed: %v", err)
	}
	if rep4.ApplyResult.InterfaceCreated || !rep4.ApplyResult.MTUUpdated || !rep4.ApplyResult.InterfaceActivated {
		t.Fatalf("expected MTU+UP recovery without recreate, got: %+v", rep4.ApplyResult)
	}
}

func TestReconcilerPartialFailureRecoveryAndOwnershipGuard(t *testing.T) {
	ctx := context.Background()
	keyPath, _, _ := writeTempPrivateKey(t)
	p1, _ := wgtypes.GeneratePrivateKey()

	cfg := config.Config{
		Version: 1,
		Node:    config.NodeConfig{Name: "node-a"},
		WireGuard: config.WireGuardConfig{
			Interface:      "mc0",
			PrivateKeyFile: keyPath,
			Address:        "10.90.0.1/24",
			ListenPort:     51820,
			Peers: []config.PeerConfig{
				{PublicKey: p1.PublicKey().String(), AllowedIPs: []string{"10.90.0.2/32"}},
			},
		},
	}
	desired, err := NewDesiredState(cfg)
	if err != nil {
		t.Fatal(err)
	}

	fb := newFakeBackend()
	fb.failOn["ApplyPeers"] = errors.New("transient netlink busy")
	rec := NewReconciler(fb, nil)

	rep, err := rec.Reconcile(ctx, desired)
	if err == nil {
		t.Fatalf("expected partial failure error")
	}
	if !rep.ApplyResult.InterfaceCreated || !rep.ApplyResult.InterfaceActivated || rep.ApplyResult.PeersApplied {
		t.Fatalf("unexpected partial apply state: %+v", rep.ApplyResult)
	}

	// Clear transient error and verify next reconcile completes peer configuration cleanly.
	delete(fb.failOn, "ApplyPeers")
	rep2, err := rec.Reconcile(ctx, desired)
	if err != nil {
		t.Fatalf("recovery Reconcile failed: %v", err)
	}
	if rep2.ApplyResult.InterfaceCreated || !rep2.ApplyResult.PeersApplied || !rep2.Converged {
		t.Fatalf("expected peer-only recovery convergence, got: %+v", rep2)
	}

	// Ownership mismatch must refuse modification.
	fb2 := newFakeBackend()
	fb2.ifaces["mc0"] = &fakeIface{
		state: wireguard.InterfaceState{Name: "mc0", Exists: true, IsWireGuard: true, Managed: false, Alias: ""},
		peers: make(map[string]wireguard.PeerState),
	}
	rec2 := NewReconciler(fb2, nil)
	if _, err := rec2.Reconcile(ctx, desired); !errors.Is(err, wireguard.ErrOwnershipMismatch) {
		t.Fatalf("expected ErrOwnershipMismatch, got: %v", err)
	}
}

func TestHostnameAndIPReconciliation(t *testing.T) {
	ctx := context.Background()
	keyPath, _, pubKey := writeTempPrivateKey(t)
	peerPriv, _ := wgtypes.GeneratePrivateKey()
	peerPub := peerPriv.PublicKey().String()

	makeDesired := func(endpoint string) DesiredState {
		return DesiredState{
			NodeName:       "node-a",
			Interface:      "mc0",
			Addresses:      []netip.Prefix{netip.MustParsePrefix("10.90.0.1/24")},
			ListenPort:     51820,
			PrivateKeyFile: keyPath,
			Peers: []DesiredPeer{
				{
					PublicKey:  peerPub,
					Endpoint:   endpoint,
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")},
				},
			},
		}
	}

	makeActual := func(actualEndpoint string) ActualState {
		return ActualState{
			Interface: wireguard.InterfaceState{
				Name:        "mc0",
				Exists:      true,
				IsWireGuard: true,
				Managed:     true,
				Alias:       wireguard.DefaultManagedAlias,
				Up:          true,
				MTU:         1420,
				Addresses:   []netip.Prefix{netip.MustParsePrefix("10.90.0.1/24")},
				ListenPort:  51820,
				PublicKey:   pubKey,
			},
			Peers: []wireguard.PeerState{
				{
					PublicKey:  peerPub,
					Endpoint:   actualEndpoint,
					AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")},
				},
			},
		}
	}

	// 1. Identical IP endpoint -> no-op.
	p, err := BuildPlan(makeDesired("192.168.5.249:51820"), pubKey, makeActual("192.168.5.249:51820"))
	if err != nil || !p.IsNoOp() {
		t.Fatalf("expected no-op for identical IP endpoint, got err=%v ops=%d", err, p.OperationCount())
	}

	// 2. Changed IP endpoint -> update peer.
	p, err = BuildPlan(makeDesired("192.168.5.250:51820"), pubKey, makeActual("192.168.5.249:51820"))
	if err != nil || len(p.UpsertPeers) != 1 {
		t.Fatalf("expected peer update for changed IP endpoint, got err=%v peers=%d", err, len(p.UpsertPeers))
	}

	// 3. Identical hostname+port with matching resolved IP -> no-op.
	opts := PlanOptions{
		ResolvedEndpoints: map[string][]netip.AddrPort{
			peerPub: {netip.MustParseAddrPort("198.51.100.1:51820")},
		},
		LastEndpoints: map[string]string{
			peerPub: "a.example.com:51820",
		},
	}
	p, err = BuildPlanWithOptions(makeDesired("a.example.com:51820"), pubKey, makeActual("198.51.100.1:51820"), opts)
	if err != nil || !p.IsNoOp() {
		t.Fatalf("expected no-op for identical hostname+port and resolved IP, got err=%v ops=%d", err, p.OperationCount())
	}

	// 4. Hostname port changed -> update peer.
	p, err = BuildPlanWithOptions(makeDesired("a.example.com:51821"), pubKey, makeActual("198.51.100.1:51820"), opts)
	if err != nil || len(p.UpsertPeers) != 1 {
		t.Fatalf("expected peer update for changed hostname port, got err=%v peers=%d", err, len(p.UpsertPeers))
	}

	// 5. Hostname changed with same port -> update peer.
	p, err = BuildPlanWithOptions(makeDesired("b.example.com:51820"), pubKey, makeActual("198.51.100.1:51820"), opts)
	if err != nil || len(p.UpsertPeers) != 1 {
		t.Fatalf("expected peer update for changed hostname, got err=%v peers=%d", err, len(p.UpsertPeers))
	}

	// 6. DNS IP changed for same hostname -> update peer.
	optsChangedIP := PlanOptions{
		ResolvedEndpoints: map[string][]netip.AddrPort{
			peerPub: {netip.MustParseAddrPort("198.51.100.2:51820")},
		},
		LastEndpoints: map[string]string{
			peerPub: "a.example.com:51820",
		},
	}
	p, err = BuildPlanWithOptions(makeDesired("a.example.com:51820"), pubKey, makeActual("198.51.100.1:51820"), optsChangedIP)
	if err != nil || len(p.UpsertPeers) != 1 {
		t.Fatalf("expected peer update for changed resolved DNS IP, got err=%v peers=%d", err, len(p.UpsertPeers))
	}

	// 7. End-to-end Reconciler test with fake DNS resolver detecting hostname change.
	fb := newFakeBackend()
	fb.resolveEp = func(ep string) string {
		switch ep {
		case "a.example.com:51820":
			return "198.51.100.10:51820"
		case "b.example.com:51820":
			return "198.51.100.20:51820"
		default:
			return ep
		}
	}
	rec := NewReconciler(fb, nil)
	rec.resolveFn = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "b.example.com" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
	}
	if _, err := rec.Reconcile(ctx, makeDesired("a.example.com:51820")); err != nil {
		t.Fatalf("initial hostname reconcile failed: %v", err)
	}

	repNoOp, err := rec.Reconcile(ctx, makeDesired("a.example.com:51820"))
	if err != nil || !repNoOp.Plan.IsNoOp() {
		t.Fatalf("expected second hostname reconcile to be no-op, got err=%v ops=%d", err, repNoOp.OperationsCount)
	}

	repChanged, err := rec.Reconcile(ctx, makeDesired("b.example.com:51820"))
	if err != nil || len(repChanged.Plan.UpsertPeers) != 1 {
		t.Fatalf("expected hostname change to trigger peer update, got err=%v peers=%d", err, len(repChanged.Plan.UpsertPeers))
	}
}
