package wireguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteConfigCreatesPrivateFile(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "private.key")
	if err := os.WriteFile(key, []byte("test-private-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "wg0.conf")
	err := WriteConfig(out, Config{PrivateKeyPath: key, Address: "10.90.0.1/24", ListenPort: 51820})
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "Address = 10.90.0.1/24") {
		t.Fatalf("config missing address: %s", data)
	}
}

func TestWriteConfigRequiresAllowedIPsForPeer(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "private.key")
	if err := os.WriteFile(key, []byte("test-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err := WriteConfig(filepath.Join(dir, "wg0.conf"), Config{
		PrivateKeyPath: key, Address: "10.90.0.1/24",
		PeerPublicKey: "peer-public-key",
	})
	if err == nil {
		t.Fatal("expected validation error")
	}
}

func TestWriteConfigRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "private.key")
	out := filepath.Join(dir, "wg0.conf")
	_ = os.WriteFile(key, []byte("test-key\n"), 0600)
	_ = os.WriteFile(out, []byte("keep me"), 0600)
	if err := WriteConfig(out, Config{PrivateKeyPath: key, Address: "10.90.0.1/24", ListenPort: 51820}); err == nil {
		t.Fatal("expected refusal to overwrite")
	}
}
