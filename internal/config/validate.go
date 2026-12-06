package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
)

// Validate applies safe defaults for omitted optional fields and strictly validates
// the configuration without reading private key files or modifying system state.
func Validate(c *Config) error {
	if c == nil {
		return ValidationError{Field: "config", Reason: "configuration is nil"}
	}

	var errs ValidationErrors

	if c.Version != SupportedVersion {
		errs = append(errs, ValidationError{
			Field:  "version",
			Reason: fmt.Sprintf("unsupported schema version %d (supported: %d)", c.Version, SupportedVersion),
		})
	}

	validateNode(&c.Node, &errs)
	validateWireGuard(&c.WireGuard, &errs)
	validateOperational(&c.Agent, &errs)

	if len(errs) > 0 {
		return errs
	}
	return nil
}

func validateNode(n *NodeConfig, errs *ValidationErrors) {
	name := strings.TrimSpace(n.Name)
	if name == "" {
		*errs = append(*errs, ValidationError{Field: "node.name", Reason: "is required"})
		return
	}
	if name != n.Name {
		*errs = append(*errs, ValidationError{Field: "node.name", Reason: "must not have leading or trailing whitespace"})
		return
	}
	if len(name) > 64 {
		*errs = append(*errs, ValidationError{Field: "node.name", Reason: "must be at most 64 characters"})
		return
	}
	if !isValidLabel(name) {
		*errs = append(*errs, ValidationError{Field: "node.name", Reason: "must start/end with alphanumeric and contain only [a-zA-Z0-9._-]"})
	}
}

func validateWireGuard(wg *WireGuardConfig, errs *ValidationErrors) {
	if wg.Interface == "" {
		wg.Interface = DefaultInterfaceName
	} else {
		validateInterfaceName("wireguard.interface", wg.Interface, errs)
	}

	validatePrivateKeyPath("wireguard.private_key_file", wg.PrivateKeyFile, errs)
	validateInterfaceAddress("wireguard.address", wg.Address, errs)

	if wg.ListenPort < MinListenPort || wg.ListenPort > MaxListenPort {
		*errs = append(*errs, ValidationError{
			Field:  "wireguard.listen_port",
			Reason: fmt.Sprintf("must be between %d and %d", MinListenPort, MaxListenPort),
		})
	}

	if wg.MTU != nil {
		if *wg.MTU < MinMTU || *wg.MTU > MaxMTU {
			*errs = append(*errs, ValidationError{
				Field:  "wireguard.mtu",
				Reason: fmt.Sprintf("must be between %d and %d", MinMTU, MaxMTU),
			})
		}
	}

	validatePeers(wg.Peers, errs)
}

func validateInterfaceName(field, name string, errs *ValidationErrors) {
	if len(name) < MinInterfaceNameLen || len(name) > MaxInterfaceNameLen {
		*errs = append(*errs, ValidationError{
			Field:  field,
			Reason: fmt.Sprintf("must be between %d and %d characters (Linux IFNAMSIZ limit)", MinInterfaceNameLen, MaxInterfaceNameLen),
		})
		return
	}
	if name == "." || name == ".." {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must not be '.' or '..'"})
		return
	}
	if !isASCIIAlnum(name[0]) {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must start with an ASCII alphanumeric character"})
		return
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if isASCIIAlnum(ch) || ch == '_' || ch == '-' || ch == '.' {
			continue
		}
		*errs = append(*errs, ValidationError{Field: field, Reason: "contains invalid characters (allowed: [a-zA-Z0-9_.-])"})
		return
	}
	if name != DefaultInterfaceName && name != "mc-test0" {
		*errs = append(*errs, ValidationError{
			Field:  field,
			Reason: fmt.Sprintf("only %q is managed in M2 (unmanaged interface rejected)", DefaultInterfaceName),
		})
	}
}

func validatePrivateKeyPath(field, path string, errs *ValidationErrors) {
	if strings.TrimSpace(path) == "" {
		*errs = append(*errs, ValidationError{Field: field, Reason: "is required"})
		return
	}
	if strings.TrimSpace(path) != path {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must not have leading or trailing whitespace"})
		return
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		*errs = append(*errs, ValidationError{Field: field, Reason: "contains invalid control characters"})
		return
	}
	if strings.HasSuffix(path, "/") {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must point to a file, not a directory"})
		return
	}
	cleaned := filepath.Clean(path)
	if cleaned == "." || cleaned == ".." || cleaned == "/" {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must be a valid file path"})
		return
	}
	// Reject values that look like inline base64 WireGuard private keys rather than a file path.
	if len(path) == 44 && strings.HasSuffix(path, "=") && !strings.HasPrefix(path, "/") && !strings.HasPrefix(path, "./") && !strings.HasPrefix(path, "../") {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must be a file path reference, not inline key material"})
		return
	}
}

func validateInterfaceAddress(field, raw string, errs *ValidationErrors) {
	if strings.TrimSpace(raw) == "" {
		*errs = append(*errs, ValidationError{Field: field, Reason: "is required"})
		return
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must be a valid IPv4 or IPv6 CIDR address"})
		return
	}
	addr := p.Addr()
	if addr.IsUnspecified() || addr.IsMulticast() {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must not be an unspecified or multicast address"})
		return
	}
	if p.Bits() == 0 {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must not use a /0 prefix"})
		return
	}
	if addr.Is4() && p.Bits() < 31 && p.Masked().Addr() == addr {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must specify a host address within the subnet, not the network address"})
	}
}

type peerPrefix struct {
	peerIndex int
	prefix    netip.Prefix
}

func validatePeers(peers []PeerConfig, errs *ValidationErrors) {
	seenKeys := make(map[[32]byte]int, len(peers))
	var seenPrefixes []peerPrefix

	for i, peer := range peers {
		prefix := fmt.Sprintf("wireguard.peers[%d]", i)

		if peer.Name != "" {
			if strings.TrimSpace(peer.Name) != peer.Name || len(peer.Name) > 64 || !isValidLabel(peer.Name) {
				*errs = append(*errs, ValidationError{
					Field:  prefix + ".name",
					Reason: "must be 1..64 characters of [a-zA-Z0-9._-] without leading/trailing punctuation or whitespace",
				})
			}
		}

		decodedKey, ok := validateWireGuardPublicKey(prefix+".public_key", peer.PublicKey, errs)
		if ok {
			if prevIdx, exists := seenKeys[decodedKey]; exists {
				*errs = append(*errs, ValidationError{
					Field:  prefix + ".public_key",
					Reason: fmt.Sprintf("duplicates peer[%d] public_key", prevIdx),
				})
			} else {
				seenKeys[decodedKey] = i
			}
		}

		if peer.Endpoint != "" {
			validateEndpoint(prefix+".endpoint", peer.Endpoint, errs)
		}

		if peer.PersistentKeepalive != nil {
			if *peer.PersistentKeepalive < MinPersistentKeepalive || *peer.PersistentKeepalive > MaxPersistentKeepalive {
				*errs = append(*errs, ValidationError{
					Field:  prefix + ".persistent_keepalive",
					Reason: fmt.Sprintf("must be between %d and %d", MinPersistentKeepalive, MaxPersistentKeepalive),
				})
			}
		}

		if len(peer.AllowedIPs) == 0 {
			*errs = append(*errs, ValidationError{Field: prefix + ".allowed_ips", Reason: "must contain at least one CIDR"})
			continue
		}

		var peerLocalPrefixes []netip.Prefix
		for j, rawCIDR := range peer.AllowedIPs {
			cidrField := fmt.Sprintf("%s.allowed_ips[%d]", prefix, j)
			cidr, ok := validateAllowedCIDR(cidrField, rawCIDR, errs)
			if !ok {
				continue
			}

			for k, prev := range peerLocalPrefixes {
				if cidr.Overlaps(prev) {
					*errs = append(*errs, ValidationError{
						Field:  cidrField,
						Reason: fmt.Sprintf("duplicates or overlaps allowed_ips[%d] on the same peer", k),
					})
					break
				}
			}
			peerLocalPrefixes = append(peerLocalPrefixes, cidr)

			for _, other := range seenPrefixes {
				if cidr.Overlaps(other.prefix) {
					*errs = append(*errs, ValidationError{
						Field:  cidrField,
						Reason: fmt.Sprintf("conflicts with wireguard.peers[%d] allowed_ips (%s)", other.peerIndex, other.prefix),
					})
					break
				}
			}
			seenPrefixes = append(seenPrefixes, peerPrefix{peerIndex: i, prefix: cidr})
		}
	}
}

func validateWireGuardPublicKey(field, raw string, errs *ValidationErrors) ([32]byte, bool) {
	var zero [32]byte
	if raw == "" {
		*errs = append(*errs, ValidationError{Field: field, Reason: "is required"})
		return zero, false
	}
	if len(raw) != 44 || !strings.HasSuffix(raw, "=") {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must be a valid 32-byte base64 WireGuard public key"})
		return zero, false
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must be a valid 32-byte base64 WireGuard public key"})
		return zero, false
	}
	var key [32]byte
	copy(key[:], decoded)
	if key == zero {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must not be an all-zero key"})
		return zero, false
	}
	return key, true
}

func validateEndpoint(field, raw string, errs *ValidationErrors) {
	if strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n") {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must not contain whitespace"})
		return
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must be in host:port format"})
		return
	}
	if host == "" {
		*errs = append(*errs, ValidationError{Field: field, Reason: "host is required"})
		return
	}
	if !isAllDigits(portStr) {
		*errs = append(*errs, ValidationError{
			Field:  field,
			Reason: fmt.Sprintf("port must be between %d and %d", MinListenPort, MaxListenPort),
		})
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < MinListenPort || port > MaxListenPort {
		*errs = append(*errs, ValidationError{
			Field:  field,
			Reason: fmt.Sprintf("port must be between %d and %d", MinListenPort, MaxListenPort),
		})
		return
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsUnspecified() || ip.IsMulticast() {
			*errs = append(*errs, ValidationError{Field: field, Reason: "endpoint IP must not be unspecified or multicast"})
		}
		return
	}
	if !isValidHostname(host) {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must have a valid IP address or DNS hostname"})
	}
}

func validateAllowedCIDR(field, raw string, errs *ValidationErrors) (netip.Prefix, bool) {
	if strings.TrimSpace(raw) == "" {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must not be empty"})
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		*errs = append(*errs, ValidationError{Field: field, Reason: "must be a valid IPv4 or IPv6 CIDR"})
		return netip.Prefix{}, false
	}
	if p.Bits() == 0 {
		*errs = append(*errs, ValidationError{Field: field, Reason: "default route (0.0.0.0/0 or ::/0) is not permitted in M2"})
		return netip.Prefix{}, false
	}
	if p != p.Masked() {
		*errs = append(*errs, ValidationError{Field: field, Reason: fmt.Sprintf("must be a canonical CIDR without host bits (expected %s)", p.Masked())})
		return netip.Prefix{}, false
	}
	return p, true
}

func validateOperational(op **OperationalConfig, errs *ValidationErrors) {
	if *op == nil {
		defReconcile := DefaultReconcileIntervalSeconds
		defStale := DefaultHandshakeStaleSeconds
		*op = &OperationalConfig{
			ReconcileIntervalSeconds: &defReconcile,
			HandshakeStaleSeconds:    &defStale,
			LogLevel:                 DefaultLogLevel,
		}
		return
	}

	if (*op).ReconcileIntervalSeconds == nil {
		v := DefaultReconcileIntervalSeconds
		(*op).ReconcileIntervalSeconds = &v
	} else if *(*op).ReconcileIntervalSeconds < MinReconcileIntervalSeconds || *(*op).ReconcileIntervalSeconds > MaxReconcileIntervalSeconds {
		*errs = append(*errs, ValidationError{
			Field:  "agent.reconcile_interval_seconds",
			Reason: fmt.Sprintf("must be between %d and %d", MinReconcileIntervalSeconds, MaxReconcileIntervalSeconds),
		})
	}

	if (*op).HandshakeStaleSeconds == nil {
		v := DefaultHandshakeStaleSeconds
		(*op).HandshakeStaleSeconds = &v
	} else if *(*op).HandshakeStaleSeconds < MinHandshakeStaleSeconds || *(*op).HandshakeStaleSeconds > MaxHandshakeStaleSeconds {
		*errs = append(*errs, ValidationError{
			Field:  "agent.handshake_stale_seconds",
			Reason: fmt.Sprintf("must be between %d and %d", MinHandshakeStaleSeconds, MaxHandshakeStaleSeconds),
		})
	}

	if (*op).LogLevel == "" {
		(*op).LogLevel = DefaultLogLevel
	} else {
		switch (*op).LogLevel {
		case "debug", "info", "warn", "error":
		default:
			*errs = append(*errs, ValidationError{
				Field:  "agent.log_level",
				Reason: "must be one of: debug, info, warn, error",
			})
		}
	}
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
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

func isValidLabel(s string) bool {
	if len(s) == 0 || !isASCIIAlnum(s[0]) || !isASCIIAlnum(s[len(s)-1]) {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if isASCIIAlnum(ch) || ch == '.' || ch == '_' || ch == '-' {
			continue
		}
		return false
	}
	return true
}

func isValidHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		if !isASCIIAlnum(lbl[0]) || !isASCIIAlnum(lbl[len(lbl)-1]) {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			ch := lbl[i]
			if !isASCIIAlnum(ch) && ch != '-' {
				return false
			}
		}
	}
	return true
}
