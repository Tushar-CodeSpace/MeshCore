package config

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeValidKey(seed byte) string {
	var b [32]byte
	for i := range b {
		b[i] = seed + byte(i) + 1
	}
	return base64.StdEncoding.EncodeToString(b[:])
}

func TestParseAndValidateValidMinimal(t *testing.T) {
	raw := []byte(`{
		"version": 1,
		"node": {"name": "node-a"},
		"wireguard": {
			"private_key_file": "/var/lib/meshcore/keys/private.key",
			"address": "10.90.0.1/24",
			"listen_port": 51820
		}
	}`)

	cfg, err := ParseAndValidate(raw)
	if err != nil {
		t.Fatalf("expected valid minimal config, got error: %v", err)
	}
	if cfg.WireGuard.Interface != DefaultInterfaceName {
		t.Fatalf("expected default interface %q, got %q", DefaultInterfaceName, cfg.WireGuard.Interface)
	}
	if cfg.WireGuard.Interface == "wg0" {
		t.Fatalf("interface must not default to wg0")
	}
	if cfg.Agent == nil || *cfg.Agent.ReconcileIntervalSeconds != DefaultReconcileIntervalSeconds {
		t.Fatalf("expected default operational settings to be populated")
	}
}

func TestParseAndValidateValidMultiplePeersAndIPv6(t *testing.T) {
	key1 := makeValidKey(1)
	key2 := makeValidKey(50)
	raw := fmt.Sprintf(`{
		"version": 1,
		"node": {"name": "node-a"},
		"wireguard": {
			"interface": "mc0",
			"private_key_file": "/var/lib/meshcore/keys/private.key",
			"address": "fd00:90::1/64",
			"listen_port": 51820,
			"mtu": 1420,
			"peers": [
				{
					"name": "node-b",
					"public_key": %q,
					"endpoint": "192.168.5.249:51820",
					"allowed_ips": ["10.90.0.2/32", "fd00:90::2/128"],
					"persistent_keepalive": 25
				},
				{
					"name": "node-c",
					"public_key": %q,
					"endpoint": "[2001:db8::10]:51821",
					"allowed_ips": ["10.90.0.3/32"]
				}
			]
		},
		"agent": {
			"reconcile_interval_seconds": 15,
			"handshake_stale_seconds": 120,
			"log_level": "debug"
		}
	}`, key1, key2)

	cfg, err := ParseAndValidate([]byte(raw))
	if err != nil {
		t.Fatalf("expected valid multi-peer config, got error: %v", err)
	}
	if len(cfg.WireGuard.Peers) != 2 {
		t.Fatalf("expected 2 peers, got %d", len(cfg.WireGuard.Peers))
	}
}

func TestParseAndValidateInvalidConfigs(t *testing.T) {
	validKey1 := makeValidKey(10)
	validKey2 := makeValidKey(20)
	allZeroKey := base64.StdEncoding.EncodeToString(make([]byte, 32))

	tests := []struct {
		name        string
		json        string
		wantContain string
	}{
		{
			name: "unsupported schema version",
			json: `{
				"version": 2,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/var/lib/meshcore/keys/private.key", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "version",
		},
		{
			name: "missing required fields",
			json: `{
				"version": 1,
				"node": {},
				"wireguard": {}
			}`,
			wantContain: "node.name",
		},
		{
			name: "invalid interface name too long",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"interface": "meshcore-interface-too-long", "private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "wireguard.interface",
		},
		{
			name: "invalid interface name characters",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"interface": "mc0;id", "private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "wireguard.interface",
		},
		{
			name: "invalid IP address",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/k", "address": "999.999.1.1/24", "listen_port": 51820}
			}`,
			wantContain: "wireguard.address",
		},
		{
			name: "invalid address missing prefix",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/k", "address": "10.90.0.1", "listen_port": 51820}
			}`,
			wantContain: "wireguard.address",
		},
		{
			name: "invalid CIDR in allowed_ips",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["not-a-cidr"]}]
				}
			}`, validKey1),
			wantContain: "allowed_ips[0]",
		},
		{
			name: "non-canonical CIDR with host bits",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["10.90.0.2/24"]}]
				}
			}`, validKey1),
			wantContain: "canonical CIDR",
		},
		{
			name: "invalid listen port zero",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 0}
			}`,
			wantContain: "wireguard.listen_port",
		},
		{
			name: "invalid listen port too high",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 70000}
			}`,
			wantContain: "wireguard.listen_port",
		},
		{
			name: "invalid MTU too low",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820, "mtu": 500}
			}`,
			wantContain: "wireguard.mtu",
		},
		{
			name: "invalid MTU too high",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820, "mtu": 70000}
			}`,
			wantContain: "wireguard.mtu",
		},
		{
			name: "invalid public key format",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": "not-valid-base64", "allowed_ips": ["10.90.0.2/32"]}]
				}
			}`,
			wantContain: "public_key",
		},
		{
			name: "all-zero public key rejected",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["10.90.0.2/32"]}]
				}
			}`, allZeroKey),
			wantContain: "all-zero",
		},
		{
			name: "duplicate peer public keys",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [
						{"public_key": %q, "allowed_ips": ["10.90.0.2/32"]},
						{"public_key": %q, "allowed_ips": ["10.90.0.3/32"]}
					]
				}
			}`, validKey1, validKey1),
			wantContain: "duplicates peer[0] public_key",
		},
		{
			name: "duplicate AllowedIPs on same peer",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["10.90.0.2/32", "10.90.0.2/32"]}]
				}
			}`, validKey1),
			wantContain: "duplicates or overlaps",
		},
		{
			name: "conflicting AllowedIPs across peers",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [
						{"public_key": %q, "allowed_ips": ["10.90.0.0/24"]},
						{"public_key": %q, "allowed_ips": ["10.90.0.2/32"]}
					]
				}
			}`, validKey1, validKey2),
			wantContain: "conflicts with wireguard.peers[0]",
		},
		{
			name: "invalid endpoint missing port",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "endpoint": "192.168.5.249", "allowed_ips": ["10.90.0.2/32"]}]
				}
			}`, validKey1),
			wantContain: "endpoint",
		},
		{
			name: "invalid endpoint port out of range",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "endpoint": "192.168.5.249:0", "allowed_ips": ["10.90.0.2/32"]}]
				}
			}`, validKey1),
			wantContain: "endpoint",
		},
		{
			name: "invalid keepalive negative",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["10.90.0.2/32"], "persistent_keepalive": -1}]
				}
			}`, validKey1),
			wantContain: "persistent_keepalive",
		},
		{
			name: "invalid keepalive too large",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["10.90.0.2/32"], "persistent_keepalive": 70000}]
				}
			}`, validKey1),
			wantContain: "persistent_keepalive",
		},
		{
			name: "IPv4 default route rejected",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["0.0.0.0/0"]}]
				}
			}`, validKey1),
			wantContain: "default route",
		},
		{
			name: "IPv6 default route rejected",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "allowed_ips": ["::/0"]}]
				}
			}`, validKey1),
			wantContain: "default route",
		},
		{
			name: "unknown JSON field rejected",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key": "inline-secret-not-allowed",
					"private_key_file": "/k",
					"address": "10.90.0.1/24",
					"listen_port": 51820
				}
			}`,
			wantContain: "unknown field",
		},
		{
			name:        "empty JSON rejected",
			json:        "   \n\t ",
			wantContain: "empty",
		},
		{
			name:        "malformed JSON rejected",
			json:        `{"version": 1, "node": `,
			wantContain: "parse configuration",
		},
		{
			name: "duplicate top-level JSON key rejected",
			json: `{
				"version": 1,
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "duplicate JSON key",
		},
		{
			name: "duplicate nested JSON key rejected",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k",
					"address": "10.90.0.1/24",
					"listen_port": 51820,
					"peers": [{"public_key": %q, "endpoint": "192.168.5.249:51820", "endpoint": "192.168.5.250:51820", "allowed_ips": ["10.90.0.2/32"]}]
				}
			}`, validKey1),
			wantContain: "wireguard.peers[0].endpoint: duplicate JSON key",
		},
		{
			name: "inline key material in private_key_file rejected",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": %q,
					"address": "10.90.0.1/24",
					"listen_port": 51820
				}
			}`, validKey1),
			wantContain: "not inline key material",
		},
		{
			name: "reserved interface wg0 rejected",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"interface": "wg0", "private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "unmanaged interface rejected",
		},
		{
			name: "reserved interface tailscale0 rejected",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"interface": "tailscale0", "private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "unmanaged interface rejected",
		},
		{
			name: "reserved interface lo rejected",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"interface": "lo", "private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "unmanaged interface rejected",
		},
		{
			name: "unmanaged interface mc1 rejected",
			json: `{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {"interface": "mc1", "private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820}
			}`,
			wantContain: "unmanaged interface rejected",
		},
		{
			name: "endpoint port with plus sign rejected",
			json: fmt.Sprintf(`{
				"version": 1,
				"node": {"name": "node-a"},
				"wireguard": {
					"private_key_file": "/k", "address": "10.90.0.1/24", "listen_port": 51820,
					"peers": [{"public_key": %q, "endpoint": "192.168.5.249:+51820", "allowed_ips": ["10.90.0.2/32"]}]
				}
			}`, validKey1),
			wantContain: "port must be between",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseAndValidate([]byte(tc.json))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantContain)
			}
			if !strings.Contains(err.Error(), tc.wantContain) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantContain, err)
			}
		})
	}
}

func TestLoadFileRejectsWorldWritableSymlinkAndUnsafeModes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	content := `{"version":1,"node":{"name":"node-a"},"wireguard":{"private_key_file":"/var/lib/meshcore/keys/private.key","address":"10.90.0.1/24","listen_port":51820}}`
	if err := os.WriteFile(path, []byte(content), 0640); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		mode os.FileMode
		want string
	}{
		{"world-writable", 0666, "group/world-writable"},
		{"group-writable", 0660, "group/world-writable"},
		{"setuid", 0640 | os.ModeSetuid, "setuid, setgid, or sticky"},
		{"setgid", 0640 | os.ModeSetgid, "setuid, setgid, or sticky"},
		{"sticky", 0640 | os.ModeSticky, "setuid, setgid, or sticky"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadFile(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q for mode %v, got: %v", tc.want, tc.mode, err)
			}
		})
	}
	_ = os.Chmod(path, 0640)

	linkPath := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(linkPath); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got: %v", err)
	}
}

func TestPrivateKeyNeverReadOrExposedInErrorsOrLogs(t *testing.T) {
	dir := t.TempDir()
	secretSentinel := "SECRET-PRIVATE-KEY-SENTINEL-099999999999999="
	keyPath := filepath.Join(dir, "private.key")
	if err := os.WriteFile(keyPath, []byte(secretSentinel+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Make private.key unreadable to verify schema loading never reads key bytes.
	if err := os.Chmod(keyPath, 0000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(keyPath, 0600) }()

	cfgPath := filepath.Join(dir, "agent.json")
	validJSON := fmt.Sprintf(`{
		"version": 1,
		"node": {"name": "node-a"},
		"wireguard": {
			"private_key_file": %q,
			"address": "10.90.0.1/24",
			"listen_port": 51820
		}
	}`, keyPath)
	if err := os.WriteFile(cfgPath, []byte(validJSON), 0600); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("expected valid config without reading private key, got: %v", err)
	}
	logger.Info("validated config", "node", cfg.Node.Name, "interface", cfg.WireGuard.Interface)

	if strings.Contains(logBuf.String(), secretSentinel) {
		t.Fatalf("log output leaked private key sentinel")
	}

	// Also verify validation errors never echo inline key-like values.
	inlineSecretJSON := fmt.Sprintf(`{
		"version": 1,
		"node": {"name": "node-a"},
		"wireguard": {
			"private_key_file": %q,
			"address": "10.90.0.1/24",
			"listen_port": 51820,
			"peers": [{"public_key": %q, "allowed_ips": ["10.90.0.2/32"]}]
		}
	}`, secretSentinel, "bad-key-"+secretSentinel)

	_, err = ParseAndValidate([]byte(inlineSecretJSON))
	if err == nil {
		t.Fatal("expected validation error")
	}
	logger.Error("validation failed", "err", err.Error())

	if strings.Contains(err.Error(), secretSentinel) {
		t.Fatalf("validation error leaked secret material: %v", err)
	}
	if strings.Contains(logBuf.String(), secretSentinel) {
		t.Fatalf("logger leaked secret material: %s", logBuf.String())
	}
}
