package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "config":
		config(os.Args[2:])
	case "version":
		fmt.Println("meshcore-agent dev (M1)")
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `MeshCore M1 - WireGuard bootstrap helper

Usage:
  meshcore-agent keygen --out-dir ./keys
  meshcore-agent config --private-key-file ./keys/private.key --address 10.90.0.1/24 --listen-port 51820 --output ./wg0.conf
  meshcore-agent version

This M1 tool generates keys and renders configuration only.
It does NOT install, enable, or modify network interfaces.`)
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

func config(args []string) {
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
