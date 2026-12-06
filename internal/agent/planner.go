package agent

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

// PlanOptions provides optional endpoint resolution context for hostname-based peer endpoints.
type PlanOptions struct {
	ResolvedEndpoints map[string][]netip.AddrPort
	LastEndpoints     map[string]string
}

// Plan describes the minimal set of safe operations required to converge actual
// WireGuard state toward desired state. It never holds private key material.
type Plan struct {
	Interface        string
	CreateInterface  bool
	CreateMTU        int
	SetMTU           int
	MissingAddresses []netip.Prefix
	SetInterfaceUp   bool
	ConfigureDevice  bool
	SetPrivateKey    bool
	SetListenPort    int
	UpsertPeers      []wireguard.PeerSpec
	PreservedPeers   []string
	UnknownPeers     []string
}

// IsNoOp reports whether no kernel mutations are required.
func (p Plan) IsNoOp() bool {
	return !p.CreateInterface &&
		p.SetMTU == 0 &&
		len(p.MissingAddresses) == 0 &&
		!p.SetInterfaceUp &&
		!p.ConfigureDevice &&
		len(p.UpsertPeers) == 0
}

// OperationCount returns the number of discrete reconciliation actions in the plan.
func (p Plan) OperationCount() int {
	n := 0
	if p.CreateInterface {
		n++
	}
	if p.SetMTU > 0 {
		n++
	}
	n += len(p.MissingAddresses)
	if p.ConfigureDevice {
		n++
	}
	if p.SetInterfaceUp {
		n++
	}
	n += len(p.UpsertPeers)
	return n
}

// BuildPlan calculates a minimal, idempotent reconciliation plan from desired state,
// expected node public key, and inspected actual kernel state.
// Unknown peers found on the interface are preserved and never scheduled for deletion.
func BuildPlan(desired DesiredState, expectedPubKey string, actual ActualState) (Plan, error) {
	return BuildPlanWithOptions(desired, expectedPubKey, actual, PlanOptions{})
}

// BuildPlanWithOptions calculates a reconciliation plan using optional resolved and previously
// applied endpoint metadata for hostname-based peer endpoints.
func BuildPlanWithOptions(desired DesiredState, expectedPubKey string, actual ActualState, opts PlanOptions) (Plan, error) {
	if err := wireguard.ValidateInterfaceName(desired.Interface); err != nil {
		return Plan{}, err
	}

	plan := Plan{
		Interface: desired.Interface,
	}

	if actual.Interface.Exists {
		if !actual.Interface.IsWireGuard {
			return Plan{}, fmt.Errorf("%w: existing interface %q is not WireGuard", wireguard.ErrInterfaceNotWireGuard, desired.Interface)
		}
		if !actual.Interface.Managed || !wireguard.IsManagedAlias(actual.Interface.Alias) {
			return Plan{}, fmt.Errorf("%w: existing interface %q is not marked as MeshCore-managed", wireguard.ErrOwnershipMismatch, desired.Interface)
		}
		if desired.MTU > 0 && actual.Interface.MTU != desired.MTU {
			plan.SetMTU = desired.MTU
		}
		if !actual.Interface.Up {
			plan.SetInterfaceUp = true
		}
	} else {
		plan.CreateInterface = true
		plan.CreateMTU = desired.MTU
		plan.SetInterfaceUp = true
	}

	// Calculate missing addresses (order-independent).
	haveAddrs := make(map[netip.Prefix]struct{}, len(actual.Interface.Addresses))
	for _, a := range actual.Interface.Addresses {
		haveAddrs[a] = struct{}{}
	}
	for _, want := range desired.Addresses {
		if _, ok := haveAddrs[want]; !ok {
			plan.MissingAddresses = append(plan.MissingAddresses, want)
		}
	}
	sortPrefixes(plan.MissingAddresses)

	// Device cryptographic identity and listen port.
	if expectedPubKey != "" && actual.Interface.PublicKey != expectedPubKey {
		plan.ConfigureDevice = true
		plan.SetPrivateKey = true
	}
	if actual.Interface.ListenPort != desired.ListenPort {
		plan.ConfigureDevice = true
		plan.SetListenPort = desired.ListenPort
	}

	// Index actual peers by public key.
	actualPeers := make(map[string]wireguard.PeerState, len(actual.Peers))
	for _, p := range actual.Peers {
		actualPeers[p.PublicKey] = p
	}

	desiredKeys := make(map[string]struct{}, len(desired.Peers))
	for _, dp := range desired.Peers {
		desiredKeys[dp.PublicKey] = struct{}{}

		ap, exists := actualPeers[dp.PublicKey]
		if !exists || peerNeedsUpdate(dp, ap, opts.ResolvedEndpoints[dp.PublicKey], opts.LastEndpoints[dp.PublicKey]) {
			var kaCopy *int
			if dp.PersistentKeepaliveSeconds != nil {
				v := *dp.PersistentKeepaliveSeconds
				kaCopy = &v
			}
			allowedCopy := append([]netip.Prefix(nil), dp.AllowedIPs...)
			plan.UpsertPeers = append(plan.UpsertPeers, wireguard.PeerSpec{
				PublicKey:                  dp.PublicKey,
				Endpoint:                   dp.Endpoint,
				AllowedIPs:                 allowedCopy,
				PersistentKeepaliveSeconds: kaCopy,
			})
		} else {
			plan.PreservedPeers = append(plan.PreservedPeers, dp.PublicKey)
		}
	}

	// Record unknown peers for observability without deleting them.
	for _, ap := range actual.Peers {
		if _, known := desiredKeys[ap.PublicKey]; !known {
			plan.UnknownPeers = append(plan.UnknownPeers, ap.PublicKey)
		}
	}

	return plan, nil
}

func peerNeedsUpdate(desired DesiredPeer, actual wireguard.PeerState, resolved []netip.AddrPort, lastApplied string) bool {
	if !endpointsMatch(desired.Endpoint, actual.Endpoint, resolved, lastApplied) {
		return true
	}

	wantKA := 0
	if desired.PersistentKeepaliveSeconds != nil {
		wantKA = *desired.PersistentKeepaliveSeconds
	}
	if wantKA != actual.PersistentKeepaliveSeconds {
		return true
	}

	actualAllowed := make([]netip.Prefix, 0, len(actual.AllowedIPs))
	for _, p := range actual.AllowedIPs {
		actualAllowed = append(actualAllowed, p.Masked())
	}
	sortPrefixes(actualAllowed)

	if len(desired.AllowedIPs) != len(actualAllowed) {
		return true
	}
	for i := range desired.AllowedIPs {
		if desired.AllowedIPs[i] != actualAllowed[i] {
			return true
		}
	}
	return false
}

func endpointsMatch(desired, actual string, resolved []netip.AddrPort, lastApplied string) bool {
	if desired == "" {
		// When no static endpoint is configured, preserve any endpoint learned by WireGuard.
		return true
	}
	if dAddr, dErr := netip.ParseAddrPort(desired); dErr == nil {
		aAddr, aErr := netip.ParseAddrPort(actual)
		return aErr == nil && dAddr == aAddr
	}
	if actual == "" {
		return false
	}

	_, dPortStr, dSplitErr := net.SplitHostPort(desired)
	_, aPortStr, aSplitErr := net.SplitHostPort(actual)
	if dSplitErr != nil || aSplitErr != nil || dPortStr != aPortStr {
		return false
	}

	if lastApplied != "" && lastApplied != desired {
		return false
	}

	aAddr, aErr := netip.ParseAddrPort(actual)
	if aErr != nil {
		return false
	}

	if len(resolved) > 0 {
		for _, candidate := range resolved {
			if candidate == aAddr {
				return true
			}
		}
		return false
	}

	return true
}
