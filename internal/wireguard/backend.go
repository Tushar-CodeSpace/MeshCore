package wireguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// DefaultInterface is the dedicated WireGuard interface managed by MeshCore.
	DefaultInterface = "mc0"

	// ManagedInterfaceAliasPrefix marks Linux links created and owned by MeshCore.
	ManagedInterfaceAliasPrefix = "meshcore:"

	// DefaultManagedAlias is the default IFLA_IFALIAS assigned to MeshCore-managed interfaces.
	DefaultManagedAlias = "meshcore:managed"

	maxInterfaceNameLen = 15
)

// InterfaceState describes the inspected state of a WireGuard network interface.
type InterfaceState struct {
	Name        string
	Index       int
	Exists      bool
	IsWireGuard bool
	Managed     bool
	Alias       string
	Up          bool
	MTU         int
	Addresses   []netip.Prefix
	ListenPort  int
	PublicKey   string
}

// DeviceConfig defines local WireGuard cryptographic and port settings.
type DeviceConfig struct {
	PrivateKey *PrivateKey
	ListenPort int
}

// PeerSpec defines desired WireGuard configuration for a single peer.
type PeerSpec struct {
	PublicKey                  string
	Endpoint                   string
	AllowedIPs                 []netip.Prefix
	PersistentKeepaliveSeconds *int
}

// PeerState describes the live kernel state of a configured WireGuard peer.
type PeerState struct {
	PublicKey                  string
	Endpoint                   string
	AllowedIPs                 []netip.Prefix
	PersistentKeepaliveSeconds int
	LastHandshake              time.Time
	ReceiveBytes               int64
	TransmitBytes              int64
}

// DeleteOptions guards destructive interface deletion behind explicit authorization.
type DeleteOptions struct {
	Authorized bool
}

// Backend abstracts Linux WireGuard link, address, and peer operations.
type Backend interface {
	InspectInterface(ctx context.Context, iface string) (InterfaceState, error)
	CreateInterface(ctx context.Context, iface string, mtu int) error
	SetInterfaceMTU(ctx context.Context, iface string, mtu int) error
	AssignAddresses(ctx context.Context, iface string, addrs []netip.Prefix) error
	SetInterfaceUp(ctx context.Context, iface string) error
	ConfigureDevice(ctx context.Context, iface string, cfg DeviceConfig) error
	ApplyPeers(ctx context.Context, iface string, peers []PeerSpec, removeKeys []string) error
	ListPeers(ctx context.Context, iface string) ([]PeerState, error)
	DeleteInterface(ctx context.Context, iface string, opts DeleteOptions) error
	Close() error
}

// ValidateInterfaceName validates a Linux WireGuard interface name and enforces
// M2 interface scope (only mc0, or mc-test0 for isolated namespace tests).
func ValidateInterfaceName(name string) error {
	if len(name) == 0 || len(name) > maxInterfaceNameLen {
		return wrapBackendErr("validate_interface", name, ErrInvalidInterfaceName, fmt.Sprintf("interface name must be 1..%d characters", maxInterfaceNameLen), nil)
	}
	if name == "." || name == ".." {
		return wrapBackendErr("validate_interface", name, ErrInvalidInterfaceName, "interface name must not be '.' or '..'", nil)
	}
	if !isASCIIAlnum(name[0]) {
		return wrapBackendErr("validate_interface", name, ErrInvalidInterfaceName, "interface name must start with an ASCII alphanumeric character", nil)
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if isASCIIAlnum(ch) || ch == '_' || ch == '-' || ch == '.' {
			continue
		}
		return wrapBackendErr("validate_interface", name, ErrInvalidInterfaceName, "interface name contains invalid characters (allowed: [a-zA-Z0-9_.-])", nil)
	}
	if name != DefaultInterface && name != "mc-test0" {
		return wrapBackendErr("validate_interface", name, ErrOwnershipMismatch, "interface is not managed by MeshCore M2 (only mc0 is managed)", nil)
	}
	return nil
}

// IsManagedAlias reports whether an interface alias indicates MeshCore ownership.
func IsManagedAlias(alias string) bool {
	return strings.HasPrefix(alias, ManagedInterfaceAliasPrefix)
}

// ToWireGuardPeerConfigs converts validated MeshCore PeerSpecs and peer keys to remove
// into wgctrl PeerConfig entries without resetting untouched peers.
func ToWireGuardPeerConfigs(peers []PeerSpec, removeKeys []string) ([]wgtypes.PeerConfig, error) {
	return ToWireGuardPeerConfigsWithContext(context.Background(), peers, removeKeys)
}

// ToWireGuardPeerConfigsWithContext converts validated MeshCore PeerSpecs and peer keys to remove
// into wgctrl PeerConfig entries while honoring ctx for any hostname endpoint resolution.
func ToWireGuardPeerConfigsWithContext(ctx context.Context, peers []PeerSpec, removeKeys []string) ([]wgtypes.PeerConfig, error) {
	out := make([]wgtypes.PeerConfig, 0, len(peers)+len(removeKeys))
	seen := make(map[wgtypes.Key]struct{}, len(peers)+len(removeKeys))

	for _, rm := range removeKeys {
		pub, err := ParsePublicKey(rm)
		if err != nil {
			return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, "invalid peer public key to remove", err)
		}
		if _, dup := seen[pub]; dup {
			return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, "duplicate peer key in removal list", nil)
		}
		seen[pub] = struct{}{}
		out = append(out, wgtypes.PeerConfig{
			PublicKey: pub,
			Remove:    true,
		})
	}

	for i, p := range peers {
		pub, err := ParsePublicKey(p.PublicKey)
		if err != nil {
			return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, fmt.Sprintf("peer[%d] has invalid public key", i), err)
		}
		if _, dup := seen[pub]; dup {
			return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, fmt.Sprintf("peer[%d] duplicates an earlier peer or removal key", i), nil)
		}
		seen[pub] = struct{}{}

		if len(p.AllowedIPs) == 0 {
			return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, fmt.Sprintf("peer[%d] requires at least one AllowedIP CIDR", i), nil)
		}
		allowed := make([]net.IPNet, 0, len(p.AllowedIPs))
		for j, prefix := range p.AllowedIPs {
			if !prefix.IsValid() || prefix.Bits() == 0 {
				return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, fmt.Sprintf("peer[%d] allowed_ips[%d] is invalid or a disallowed default route", i, j), nil)
			}
			canonical := prefix.Masked()
			allowed = append(allowed, prefixToIPNet(canonical))
		}

		var endpointAddr *net.UDPAddr
		if p.Endpoint != "" {
			ep, err := resolveEndpointUDPAddr(ctx, p.Endpoint)
			if err != nil {
				return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, fmt.Sprintf("peer[%d] invalid endpoint", i), err)
			}
			endpointAddr = ep
		}

		var keepalive *time.Duration
		if p.PersistentKeepaliveSeconds != nil {
			secs := *p.PersistentKeepaliveSeconds
			if secs < 0 || secs > 65535 {
				return nil, wrapBackendErr("convert_peers", "", ErrInvalidPeerConfig, fmt.Sprintf("peer[%d] persistent_keepalive must be 0..65535", i), nil)
			}
			d := time.Duration(secs) * time.Second
			keepalive = &d
		}

		out = append(out, wgtypes.PeerConfig{
			PublicKey:                   pub,
			Endpoint:                    endpointAddr,
			ReplaceAllowedIPs:           true,
			AllowedIPs:                  allowed,
			PersistentKeepaliveInterval: keepalive,
		})
	}

	return out, nil
}

func resolveEndpointUDPAddr(ctx context.Context, endpoint string) (*net.UDPAddr, error) {
	if strings.TrimSpace(endpoint) != endpoint || strings.ContainsAny(endpoint, " \t\r\n") {
		return nil, fmt.Errorf("endpoint must not contain whitespace")
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, err
	}
	if !isAllDigits(portStr) {
		return nil, fmt.Errorf("port must contain digits only")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("port must be between 1 and 65535")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsUnspecified() || addr.IsMulticast() {
			return nil, fmt.Errorf("endpoint IP must not be unspecified or multicast")
		}
		return &net.UDPAddr{IP: addr.AsSlice(), Port: port, Zone: addr.Zone()}, nil
	}

	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := (&net.Resolver{}).LookupIPAddr(resolveCtx, host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		return &net.UDPAddr{IP: addr.AsSlice(), Port: port, Zone: ip.Zone}, nil
	}
	return nil, fmt.Errorf("no valid unicast IP resolved for endpoint host %q", host)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func prefixToIPNet(p netip.Prefix) net.IPNet {
	return net.IPNet{
		IP:   p.Addr().AsSlice(),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}
