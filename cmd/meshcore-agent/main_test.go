package main

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tushar-CodeSpace/MeshCore/internal/agent"
	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

func TestValidateConfigFile(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "agent.json")
	validJSON := `{
		"version": 1,
		"node": {"name": "node-a"},
		"wireguard": {
			"private_key_file": "/var/lib/meshcore/keys/private.key",
			"address": "10.90.0.1/24",
			"listen_port": 51820
		}
	}`
	if err := os.WriteFile(validPath, []byte(validJSON), 0600); err != nil {
		t.Fatal(err)
	}

	summary, err := validateConfigFile(validPath)
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	if !strings.Contains(summary, "interface=mc0") || !strings.Contains(summary, "node=node-a") {
		t.Fatalf("unexpected summary: %s", summary)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"version": 99}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := validateConfigFile(badPath); err == nil {
		t.Fatal("expected validation failure")
	}
}

func TestCLIStatusAndPeersFormatting(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "agent.sock")

	// When daemon is not running, status queries must report ErrAgentNotRunning cleanly.
	if _, err := fetchStatusText(context.Background(), sockPath, false); !errors.Is(err, agent.ErrAgentNotRunning) {
		t.Fatalf("expected ErrAgentNotRunning, got: %v", err)
	}

	store := agent.NewStatusStore(agentVersion, "node-a", "mc0", time.Now().UTC())
	store.RecordSuccess(
		agent.DesiredState{
			NodeName:  "node-a",
			Interface: "mc0",
			Peers: []agent.DesiredPeer{
				{Name: "node-b", PublicKey: "peerPubKey=="},
			},
		},
		agent.ActualState{
			Interface: wireguard.InterfaceState{
				Name:       "mc0",
				Exists:     true,
				Up:         true,
				Managed:    true,
				MTU:        1420,
				ListenPort: 51820,
				Addresses:  []netip.Prefix{netip.MustParsePrefix("10.90.0.1/24")},
			},
			Peers: []wireguard.PeerState{
				{
					PublicKey:     "peerPubKey==",
					Endpoint:      "192.168.5.249:51820",
					AllowedIPs:    []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")},
					ReceiveBytes:  1024,
					TransmitBytes: 2048,
				},
			},
		},
		180*time.Second,
		time.Now().UTC(),
	)

	srv, err := agent.StartIPCServer(sockPath, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	statusOut, err := fetchStatusText(context.Background(), sockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(statusOut, "Interface:     mc0 (UP)") || !strings.Contains(statusOut, "Health:        healthy") {
		t.Fatalf("unexpected status output:\n%s", statusOut)
	}

	ifaceOut, err := fetchInterfaceStatusText(context.Background(), sockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ifaceOut, "10.90.0.1/24") || !strings.Contains(ifaceOut, "Managed:     true") {
		t.Fatalf("unexpected interface output:\n%s", ifaceOut)
	}

	peersOut, err := fetchPeersListText(context.Background(), sockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(peersOut, "node-b (peerPubKey==)") || !strings.Contains(peersOut, "rx=1024 B, tx=2048 B") {
		t.Fatalf("unexpected peers output:\n%s", peersOut)
	}
}

func TestSystemdUnitMatchesDeploymentFile(t *testing.T) {
	deployed, err := os.ReadFile(filepath.Join("..", "..", "deployments", "systemd", "meshcore-agent.service"))
	if err != nil {
		t.Fatal(err)
	}
	if string(deployed) != systemdUnitTemplate {
		t.Fatalf("embedded systemd unit template differs from deployments/systemd/meshcore-agent.service")
	}
	for _, line := range strings.Split(string(deployed), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "ConfigurationDirectory=") || strings.HasPrefix(trimmed, "ConfigurationDirectoryMode=") {
			t.Fatalf("systemd unit must not set %q (would grant /etc/meshcore write ownership to meshcore user)", trimmed)
		}
	}
	for _, required := range []string{"UMask=0027", "ProtectSystem=strict", "NoNewPrivileges=true", "AmbientCapabilities=CAP_NET_ADMIN"} {
		if !strings.Contains(string(deployed), required) {
			t.Fatalf("systemd unit missing required hardening directive %q", required)
		}
	}

	dryMsg, err := installServiceUnit(defaultSystemdUnitPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(dryMsg, "/etc/meshcore") || !strings.Contains(dryMsg, "meshcore:meshcore") {
		t.Fatalf("dry-run service install missing user/directory provisioning details: %s", dryMsg)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "meshcore-agent.service")
	msg, err := installServiceUnit(target, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "NOT started or enabled") {
		t.Fatalf("unexpected install message: %s", msg)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal(err)
	}
	if _, err := uninstallServiceUnit(target, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected unit file to be removed")
	}
}
