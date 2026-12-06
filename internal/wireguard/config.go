package wireguard

import (
	"fmt"
	"os"
	"strings"
)

type Config struct {
	PrivateKeyPath string
	Address        string
	ListenPort     int
	PeerPublicKey  string
	PeerEndpoint   string
	AllowedIPs     string
}

func WriteConfig(path string, c Config) error {
	if c.ListenPort < 1 || c.ListenPort > 65535 {
		return fmt.Errorf("listen port must be between 1 and 65535")
	}
	keyBytes, err := os.ReadFile(c.PrivateKeyPath)
	if err != nil {
		return fmt.Errorf("read private key: %w", err)
	}
	key := strings.TrimSpace(string(keyBytes))
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return fmt.Errorf("private key file must contain exactly one non-empty line")
	}
	if strings.TrimSpace(c.Address) == "" {
		return fmt.Errorf("address is required")
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s\nListenPort = %d\n", key, c.Address, c.ListenPort)
	if c.PeerPublicKey != "" {
		if c.AllowedIPs == "" {
			return fmt.Errorf("--allowed-ips is required when --peer-public-key is set")
		}
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", strings.TrimSpace(c.PeerPublicKey), c.AllowedIPs)
		if c.PeerEndpoint != "" {
			fmt.Fprintf(&b, "Endpoint = %s\nPersistentKeepalive = 25\n", strings.TrimSpace(c.PeerEndpoint))
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create config (refusing to overwrite): %w", err)
	}
	defer f.Close()
	if _, err := f.WriteString(b.String()); err != nil {
		_ = os.Remove(path)
		return err
	}
	return f.Chmod(0600)
}
