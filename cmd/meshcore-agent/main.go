package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Tushar-CodeSpace/MeshCore/internal/agent"
	"github.com/Tushar-CodeSpace/MeshCore/internal/config"
	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

const agentVersion = "dev (M2)"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "config":
		configCmd(os.Args[2:])
	case "validate":
		validateCmd(os.Args[2:])
	case "run":
		runCmd(os.Args[2:])
	case "status":
		statusCmd(os.Args[2:])
	case "interface":
		interfaceCmd(os.Args[2:])
	case "peers":
		peersCmd(os.Args[2:])
	case "service":
		serviceCmd(os.Args[2:])
	case "version":
		fmt.Printf("meshcore-agent %s\n", agentVersion)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `MeshCore Agent (M2) - WireGuard bootstrap & autonomous Linux agent

Usage:
  meshcore-agent run --config /etc/meshcore/agent.json [--socket /run/meshcore/agent.sock]
  meshcore-agent validate --config /etc/meshcore/agent.json
  meshcore-agent status [--socket /run/meshcore/agent.sock] [--json]
  meshcore-agent interface status [--socket /run/meshcore/agent.sock] [--json]
  meshcore-agent peers list [--socket /run/meshcore/agent.sock] [--json]
  meshcore-agent service <status|install|uninstall>
  meshcore-agent keygen --out-dir ./keys
  meshcore-agent config --private-key-file ./keys/private.key --address 10.90.0.1/24 --listen-port 51820 --output ./wg0.conf
  meshcore-agent version`)
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out-dir", "./keys", "directory for private.key and public.key")
	_ = fs.Parse(args)
	if err := wireguard.GenerateKeypair(*out); err != nil {
		fmt.Fprintln(os.Stderr, "keygen:", err)
		os.Exit(1)
	}
	fmt.Printf("Keypair created in %s (private key permissions: 0600)\n", *out)
}

func configCmd(args []string) {
	fs := flag.NewFlagSet("config", flag.ExitOnError)
	privateKey := fs.String("private-key-file", "", "path to local private key")
	address := fs.String("address", "", "local tunnel address, e.g. 10.90.0.1/24")
	listenPort := fs.Int("listen-port", 51820, "WireGuard UDP listen port")
	output := fs.String("output", "./wg0.conf", "output configuration path")
	peerKey := fs.String("peer-public-key", "", "optional peer public key")
	peerEndpoint := fs.String("peer-endpoint", "", "optional peer endpoint host:port")
	allowedIPs := fs.String("allowed-ips", "", "peer allowed IPs, e.g. 10.90.0.2/32")
	_ = fs.Parse(args)

	if *privateKey == "" || *address == "" {
		fmt.Fprintln(os.Stderr, "config: --private-key-file and --address are required")
		fs.Usage()
		os.Exit(2)
	}
	cfg := wireguard.Config{
		PrivateKeyPath: *privateKey,
		Address:        *address,
		ListenPort:     *listenPort,
		PeerPublicKey:  *peerKey,
		PeerEndpoint:   *peerEndpoint,
		AllowedIPs:     *allowedIPs,
	}
	if err := wireguard.WriteConfig(*output, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(1)
	}
	fmt.Printf("WireGuard configuration written to %s\n", *output)
}

func validateCmd(args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "path to agent configuration JSON file")
	_ = fs.Parse(args)

	summary, err := validateConfigFile(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "validate:", err)
		os.Exit(1)
	}
	fmt.Println(summary)
}

func validateConfigFile(path string) (string, error) {
	cfg, err := config.LoadFile(path)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"Configuration valid: %s (version=%d node=%s interface=%s peers=%d)",
		path, cfg.Version, cfg.Node.Name, cfg.WireGuard.Interface, len(cfg.WireGuard.Peers),
	), nil
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "path to agent configuration JSON file")
	sockPath := fs.String("socket", agent.DefaultSocketPath, "Unix domain socket path for read-only status IPC")
	_ = fs.Parse(args)

	backend, err := wireguard.NewLinuxBackend()
	if err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		os.Exit(1)
	}
	defer backend.Close()

	ag, err := agent.New(agent.Options{
		ConfigPath: *cfgPath,
		Version:    agentVersion,
		SocketPath: *sockPath,
		Backend:    backend,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		os.Exit(1)
	}

	if err := ag.Run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "run:", err)
		os.Exit(1)
	}
}

func statusCmd(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	sockPath := fs.String("socket", agent.DefaultSocketPath, "Unix domain socket path")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	out, err := fetchStatusText(context.Background(), *sockPath, *asJSON)
	if err != nil {
		fmt.Fprintln(os.Stderr, "status:", err)
		os.Exit(1)
	}
	fmt.Print(out)
}

func interfaceCmd(args []string) {
	if len(args) < 1 || args[0] != "status" {
		fmt.Fprintln(os.Stderr, "interface: expected subcommand 'status'")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("interface status", flag.ExitOnError)
	sockPath := fs.String("socket", agent.DefaultSocketPath, "Unix domain socket path")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args[1:])

	out, err := fetchInterfaceStatusText(context.Background(), *sockPath, *asJSON)
	if err != nil {
		fmt.Fprintln(os.Stderr, "interface status:", err)
		os.Exit(1)
	}
	fmt.Print(out)
}

func peersCmd(args []string) {
	if len(args) < 1 || args[0] != "list" {
		fmt.Fprintln(os.Stderr, "peers: expected subcommand 'list'")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("peers list", flag.ExitOnError)
	sockPath := fs.String("socket", agent.DefaultSocketPath, "Unix domain socket path")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args[1:])

	out, err := fetchPeersListText(context.Background(), *sockPath, *asJSON)
	if err != nil {
		fmt.Fprintln(os.Stderr, "peers list:", err)
		os.Exit(1)
	}
	fmt.Print(out)
}

func fetchStatusText(ctx context.Context, sockPath string, asJSON bool) (string, error) {
	snap, err := agent.QueryStatus(ctx, sockPath)
	if err != nil {
		return "", err
	}
	if asJSON {
		b, err := json.MarshalIndent(snap, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	}
	return agent.FormatStatusText(snap), nil
}

func fetchInterfaceStatusText(ctx context.Context, sockPath string, asJSON bool) (string, error) {
	snap, err := agent.QueryStatus(ctx, sockPath)
	if err != nil {
		return "", err
	}
	if asJSON {
		b, err := json.MarshalIndent(snap.Interface, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	}
	iface := snap.Interface
	var b strings.Builder
	fmt.Fprintf(&b, "Interface:   %s\n", iface.Name)
	fmt.Fprintf(&b, "Exists:      %v\n", iface.Exists)
	fmt.Fprintf(&b, "State:       %s\n", map[bool]string{true: "UP", false: "DOWN"}[iface.Up])
	fmt.Fprintf(&b, "Managed:     %v\n", iface.Managed)
	fmt.Fprintf(&b, "MTU:         %d\n", iface.MTU)
	fmt.Fprintf(&b, "Listen Port: %d\n", iface.ListenPort)
	if iface.PublicKey != "" {
		fmt.Fprintf(&b, "Public Key:  %s\n", iface.PublicKey)
	}
	if len(iface.Addresses) > 0 {
		fmt.Fprintf(&b, "Addresses:   %s\n", strings.Join(iface.Addresses, ", "))
	}
	return b.String(), nil
}

func fetchPeersListText(ctx context.Context, sockPath string, asJSON bool) (string, error) {
	snap, err := agent.QueryStatus(ctx, sockPath)
	if err != nil {
		return "", err
	}
	if asJSON {
		b, err := json.MarshalIndent(snap.Peers, "", "  ")
		if err != nil {
			return "", err
		}
		return string(b) + "\n", nil
	}
	if len(snap.Peers) == 0 {
		return "No peers configured.\n", nil
	}
	var b strings.Builder
	for i, p := range snap.Peers {
		label := p.PublicKey
		if p.Name != "" {
			label = fmt.Sprintf("%s (%s)", p.Name, p.PublicKey)
		}
		hs := "never"
		if p.LastHandshake != nil {
			hs = p.LastHandshake.Format(time.RFC3339)
		}
		fmt.Fprintf(&b, "[%d] %s\n", i+1, label)
		fmt.Fprintf(&b, "    State:       %s\n", p.State)
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "    Endpoint:    %s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "    AllowedIPs:  %s\n", strings.Join(p.AllowedIPs, ", "))
		fmt.Fprintf(&b, "    Handshake:   %s\n", hs)
		fmt.Fprintf(&b, "    Transfer:    rx=%d B, tx=%d B\n", p.ReceiveBytes, p.TransmitBytes)
	}
	return b.String(), nil
}
