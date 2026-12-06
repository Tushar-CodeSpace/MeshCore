package agent

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/Tushar-CodeSpace/MeshCore/internal/config"
	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

// DesiredState captures the validated, secret-free desired configuration for the local node.
// Private key bytes are never stored in DesiredState.
type DesiredState struct {
	NodeName       string
	Interface      string
	Addresses      []netip.Prefix
	MTU            int
	ListenPort     int
	PrivateKeyFile string
	Peers          []DesiredPeer
}

// DesiredPeer captures the canonical desired state of a single WireGuard peer.
type DesiredPeer struct {
	Name                       string
	PublicKey                  string
	Endpoint                   string
	AllowedIPs                 []netip.Prefix
	PersistentKeepaliveSeconds *int
}

// ActualState captures the live inspected WireGuard interface and peer state.
type ActualState struct {
	Interface wireguard.InterfaceState
	Peers     []wireguard.PeerState
}

// NewDesiredState converts a validated config.Config into a canonical DesiredState.
// It never reads private key contents.
func NewDesiredState(cfg config.Config) (DesiredState, error) {
	if err := config.Validate(&cfg); err != nil {
		return DesiredState{}, fmt.Errorf("invalid configuration: %w", err)
	}

	addr, err := netip.ParsePrefix(cfg.WireGuard.Address)
	if err != nil {
		return DesiredState{}, fmt.Errorf("parse interface address: %w", err)
	}

	mtu := 0
	if cfg.WireGuard.MTU != nil {
		mtu = *cfg.WireGuard.MTU
	}

	peers := make([]DesiredPeer, 0, len(cfg.WireGuard.Peers))
	for _, p := range cfg.WireGuard.Peers {
		allowed := make([]netip.Prefix, 0, len(p.AllowedIPs))
		for _, raw := range p.AllowedIPs {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return DesiredState{}, fmt.Errorf("parse peer %q allowed IP %q: %w", p.PublicKey, raw, err)
			}
			allowed = append(allowed, prefix.Masked())
		}
		sortPrefixes(allowed)

		var ka *int
		if p.PersistentKeepalive != nil {
			v := *p.PersistentKeepalive
			ka = &v
		}

		peers = append(peers, DesiredPeer{
			Name:                       p.Name,
			PublicKey:                  p.PublicKey,
			Endpoint:                   p.Endpoint,
			AllowedIPs:                 allowed,
			PersistentKeepaliveSeconds: ka,
		})
	}

	sort.Slice(peers, func(i, j int) bool {
		return peers[i].PublicKey < peers[j].PublicKey
	})

	return DesiredState{
		NodeName:       cfg.Node.Name,
		Interface:      cfg.WireGuard.Interface,
		Addresses:      []netip.Prefix{addr},
		MTU:            mtu,
		ListenPort:     cfg.WireGuard.ListenPort,
		PrivateKeyFile: cfg.WireGuard.PrivateKeyFile,
		Peers:          peers,
	}, nil
}

func sortPrefixes(prefixes []netip.Prefix) {
	sort.Slice(prefixes, func(i, j int) bool {
		if cmp := prefixes[i].Addr().Compare(prefixes[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
}
