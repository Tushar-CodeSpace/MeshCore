package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	defaultSystemdUnitPath = "/etc/systemd/system/meshcore-agent.service"
	systemdServiceName     = "meshcore-agent.service"
	serviceUserName        = "meshcore"
	serviceGroupName       = "meshcore"
	serviceConfigDir       = "/etc/meshcore"
	serviceStateDir        = "/var/lib/meshcore"
	serviceKeysDir         = "/var/lib/meshcore/keys"
	serviceRunDir          = "/run/meshcore"
)

const systemdUnitTemplate = `[Unit]
Description=MeshCore Autonomous WireGuard Agent
Documentation=https://github.com/Tushar-CodeSpace/MeshCore
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=meshcore
Group=meshcore
UMask=0027
ExecStart=/usr/local/bin/meshcore-agent run --config /etc/meshcore/agent.json --socket /run/meshcore/agent.sock
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5s
TimeoutStopSec=15s

# Least-privilege capability model:
# Note: CAP_NET_ADMIN remains a powerful network-administration capability even when running under an unprivileged UID.
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=true

# Managed writable directories (owned by meshcore:meshcore).
# /etc/meshcore is intentionally NOT listed in ConfigurationDirectory= so it stays
# root:meshcore (0750) with agent.json root:meshcore (0640), read-only to the daemon.
StateDirectory=meshcore
StateDirectoryMode=0700
RuntimeDirectory=meshcore
RuntimeDirectoryMode=0750

# Filesystem & kernel hardening
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictNamespaces=true
RestrictRealtime=true
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
`

func serviceCmd(args []string) {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "service: subcommand required (status, install, uninstall)")
		os.Exit(2)
	}
	switch args[0] {
	case "status":
		serviceStatusCmd(args[1:])
	case "install":
		serviceInstallCmd(args[1:])
	case "uninstall":
		serviceUninstallCmd(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "service: unknown subcommand %q (expected status, install, uninstall)\n", args[0])
		os.Exit(2)
	}
}

func serviceStatusCmd(args []string) {
	fs := flag.NewFlagSet("service status", flag.ExitOnError)
	_ = fs.Parse(args)

	if _, err := exec.LookPath("systemctl"); err != nil {
		fmt.Fprintln(os.Stderr, "service status: systemctl not found on this host")
		os.Exit(1)
	}
	cmd := exec.Command("systemctl", "status", systemdServiceName, "--no-pager")
	out, err := cmd.CombinedOutput()
	fmt.Print(string(out))
	if err != nil {
		os.Exit(1)
	}
}

func serviceInstallCmd(args []string) {
	fs := flag.NewFlagSet("service install", flag.ExitOnError)
	unitPath := fs.String("unit-path", defaultSystemdUnitPath, "systemd unit destination path")
	dryRun := fs.Bool("dry-run", false, "print unit file without writing to disk")
	_ = fs.Parse(args)

	msg, err := installServiceUnit(*unitPath, *dryRun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "service install:", err)
		os.Exit(1)
	}
	fmt.Print(msg)
}

func installServiceUnit(unitPath string, dryRun bool) (string, error) {
	if strings.TrimSpace(unitPath) == "" {
		return "", fmt.Errorf("unit-path is required")
	}
	if dryRun {
		return fmt.Sprintf(
			"Dry run: would provision user/group %s:%s, directories (%s 0750 root:%s, %s 0700, %s 0700, %s 0750), and write systemd unit to %s:\n\n%s",
			serviceUserName, serviceGroupName, serviceConfigDir, serviceGroupName, serviceStateDir, serviceKeysDir, serviceRunDir, unitPath, systemdUnitTemplate,
		), nil
	}
	if unitPath == defaultSystemdUnitPath {
		if err := ensureServiceUserAndDirs(); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0755); err != nil {
		return "", fmt.Errorf("create unit directory: %w", err)
	}
	if err := os.WriteFile(unitPath, []byte(systemdUnitTemplate), 0644); err != nil {
		return "", fmt.Errorf("write systemd unit: %w", err)
	}
	if unitPath == defaultSystemdUnitPath {
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "daemon-reload").Run()
		}
	}
	return fmt.Sprintf(
		"Installed systemd unit to %s (mode 0644).\nService was NOT started or enabled automatically.\nNext: ensure /var/lib/meshcore/keys/private.key and /etc/meshcore/agent.json exist, then run:\n  sudo systemctl enable --now %s\n",
		unitPath, systemdServiceName,
	), nil
}

func ensureServiceUserAndDirs() error {
	if _, err := user.LookupGroup(serviceGroupName); err != nil {
		if out, runErr := exec.Command("groupadd", "--system", serviceGroupName).CombinedOutput(); runErr != nil {
			return fmt.Errorf("create group %s: %w (%s)", serviceGroupName, runErr, strings.TrimSpace(string(out)))
		}
	}
	if _, err := user.Lookup(serviceUserName); err != nil {
		if out, runErr := exec.Command(
			"useradd", "--system",
			"--gid", serviceGroupName,
			"--home-dir", serviceStateDir,
			"--shell", "/usr/sbin/nologin",
			"--comment", "MeshCore Agent",
			serviceUserName,
		).CombinedOutput(); runErr != nil {
			return fmt.Errorf("create user %s: %w (%s)", serviceUserName, runErr, strings.TrimSpace(string(out)))
		}
	}

	u, err := user.Lookup(serviceUserName)
	if err != nil {
		return fmt.Errorf("lookup user %s: %w", serviceUserName, err)
	}
	g, err := user.LookupGroup(serviceGroupName)
	if err != nil {
		return fmt.Errorf("lookup group %s: %w", serviceGroupName, err)
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return fmt.Errorf("parse uid %q: %w", u.Uid, err)
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil {
		return fmt.Errorf("parse gid %q: %w", g.Gid, err)
	}

	dirs := []struct {
		path string
		mode os.FileMode
		uid  int
		gid  int
	}{
		{serviceConfigDir, 0750, 0, gid},
		{serviceStateDir, 0700, uid, gid},
		{serviceKeysDir, 0700, uid, gid},
		{serviceRunDir, 0750, uid, gid},
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return fmt.Errorf("create directory %s: %w", d.path, err)
		}
		if err := os.Chown(d.path, d.uid, d.gid); err != nil {
			return fmt.Errorf("chown directory %s: %w", d.path, err)
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return fmt.Errorf("chmod directory %s: %w", d.path, err)
		}
	}
	return nil
}

func serviceUninstallCmd(args []string) {
	fs := flag.NewFlagSet("service uninstall", flag.ExitOnError)
	unitPath := fs.String("unit-path", defaultSystemdUnitPath, "systemd unit path to remove")
	dryRun := fs.Bool("dry-run", false, "show what would be removed without making changes")
	_ = fs.Parse(args)

	msg, err := uninstallServiceUnit(*unitPath, *dryRun)
	if err != nil {
		fmt.Fprintln(os.Stderr, "service uninstall:", err)
		os.Exit(1)
	}
	fmt.Print(msg)
}

func uninstallServiceUnit(unitPath string, dryRun bool) (string, error) {
	if strings.TrimSpace(unitPath) == "" {
		return "", fmt.Errorf("unit-path is required")
	}
	if dryRun {
		return fmt.Sprintf("Dry run: would remove %s (preserving /etc/meshcore, /var/lib/meshcore, and WireGuard interfaces)\n", unitPath), nil
	}
	if unitPath == defaultSystemdUnitPath {
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "stop", systemdServiceName).Run()
			_ = exec.Command("systemctl", "disable", systemdServiceName).Run()
		}
	}
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("remove unit file %s: %w", unitPath, err)
	}
	if unitPath == defaultSystemdUnitPath {
		if _, err := exec.LookPath("systemctl"); err == nil {
			_ = exec.Command("systemctl", "daemon-reload").Run()
		}
	}
	return fmt.Sprintf("Removed %s. Preserved /etc/meshcore, /var/lib/meshcore, and WireGuard interfaces.\n", unitPath), nil
}
