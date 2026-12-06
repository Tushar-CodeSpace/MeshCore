package config

const (
	// DefaultConfigPath is the default location of the MeshCore agent configuration on Linux.
	DefaultConfigPath = "/etc/meshcore/agent.json"

	// DefaultInterfaceName is the default WireGuard interface managed by MeshCore.
	DefaultInterfaceName = "mc0"

	// SupportedVersion is the only configuration schema version supported in M2.
	SupportedVersion = 1

	// MinInterfaceNameLen and MaxInterfaceNameLen enforce Linux IFNAMSIZ-1 constraints.
	MinInterfaceNameLen = 1
	MaxInterfaceNameLen = 15

	// MinListenPort and MaxListenPort bound WireGuard UDP listen ports.
	MinListenPort = 1
	MaxListenPort = 65535

	// MinMTU and MaxMTU bound optional WireGuard interface MTU values (IPv6 minimum 1280).
	MinMTU = 1280
	MaxMTU = 65535

	// MinPersistentKeepalive and MaxPersistentKeepalive bound WireGuard keepalive intervals (uint16 seconds).
	MinPersistentKeepalive = 0
	MaxPersistentKeepalive = 65535

	// Default operational settings applied when the optional agent section is omitted.
	DefaultReconcileIntervalSeconds = 30
	MinReconcileIntervalSeconds     = 5
	MaxReconcileIntervalSeconds     = 3600

	DefaultHandshakeStaleSeconds = 180
	MinHandshakeStaleSeconds     = 30
	MaxHandshakeStaleSeconds     = 86400

	DefaultLogLevel = "info"
)

// Config represents the top-level versioned MeshCore agent configuration.
type Config struct {
	Version   int                `json:"version"`
	Node      NodeConfig         `json:"node"`
	WireGuard WireGuardConfig    `json:"wireguard"`
	Agent     *OperationalConfig `json:"agent,omitempty"`
}

// NodeConfig identifies the local MeshCore host.
type NodeConfig struct {
	Name string `json:"name"`
}

// WireGuardConfig defines the local WireGuard interface and authorized peers.
type WireGuardConfig struct {
	Interface      string       `json:"interface,omitempty"`
	PrivateKeyFile string       `json:"private_key_file"`
	Address        string       `json:"address"`
	ListenPort     int          `json:"listen_port"`
	MTU            *int         `json:"mtu,omitempty"`
	Peers          []PeerConfig `json:"peers,omitempty"`
}

// PeerConfig defines a single authorized WireGuard peer.
type PeerConfig struct {
	Name                string   `json:"name,omitempty"`
	PublicKey           string   `json:"public_key"`
	Endpoint            string   `json:"endpoint,omitempty"`
	AllowedIPs          []string `json:"allowed_ips"`
	PersistentKeepalive *int     `json:"persistent_keepalive,omitempty"`
}

// OperationalConfig defines non-cryptographic daemon runtime settings.
type OperationalConfig struct {
	ReconcileIntervalSeconds *int   `json:"reconcile_interval_seconds,omitempty"`
	HandshakeStaleSeconds    *int   `json:"handshake_stale_seconds,omitempty"`
	LogLevel                 string `json:"log_level,omitempty"`
}
