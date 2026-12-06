//go:build linux

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// LinuxBackend implements Backend using Linux Netlink (rtnetlink) and wgctrl-go (genetlink).
type LinuxBackend struct {
	wg *wgctrl.Client
	nl *netlink.Handle
}

// NewLinuxBackend creates a Linux WireGuard backend for the current network namespace.
func NewLinuxBackend() (*LinuxBackend, error) {
	wgClient, err := wgctrl.New()
	if err != nil {
		return nil, mapKernelErr("init_wgctrl", "", ErrWireGuardConfig, err)
	}
	nlHandle, err := netlink.NewHandle()
	if err != nil {
		_ = wgClient.Close()
		return nil, mapKernelErr("init_netlink", "", ErrNetlink, err)
	}
	return &LinuxBackend{wg: wgClient, nl: nlHandle}, nil
}

// NewLinuxBackendWithHandle constructs a LinuxBackend with an explicit netlink.Handle
// (used by isolated network-namespace tests).
func NewLinuxBackendWithHandle(wgClient *wgctrl.Client, nlHandle *netlink.Handle) (*LinuxBackend, error) {
	if wgClient == nil || nlHandle == nil {
		return nil, wrapBackendErr("init", "", ErrNetlink, "wgctrl client and netlink handle are required", nil)
	}
	return &LinuxBackend{wg: wgClient, nl: nlHandle}, nil
}

// Close releases underlying Netlink and WireGuard sockets.
func (b *LinuxBackend) Close() error {
	var errs []error
	if b.wg != nil {
		if err := b.wg.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if b.nl != nil {
		b.nl.Close()
	}
	return errors.Join(errs...)
}

// InspectInterface inspects the named interface without modifying kernel state.
func (b *LinuxBackend) InspectInterface(ctx context.Context, iface string) (InterfaceState, error) {
	if err := ctx.Err(); err != nil {
		return InterfaceState{}, err
	}
	if err := ValidateInterfaceName(iface); err != nil {
		return InterfaceState{}, err
	}

	link, err := b.nl.LinkByName(iface)
	if err != nil {
		if isLinkNotFound(err) {
			return InterfaceState{Name: iface, Exists: false}, wrapBackendErr("inspect_interface", iface, ErrInterfaceNotFound, "", err)
		}
		return InterfaceState{}, mapKernelErr("inspect_interface", iface, ErrNetlink, err)
	}

	attrs := link.Attrs()
	state := InterfaceState{
		Name:        attrs.Name,
		Index:       attrs.Index,
		Exists:      true,
		IsWireGuard: link.Type() == "wireguard",
		Managed:     link.Type() == "wireguard" && IsManagedAlias(attrs.Alias),
		Alias:       attrs.Alias,
		Up:          attrs.Flags&net.FlagUp != 0,
		MTU:         attrs.MTU,
	}

	nlAddrs, err := b.nl.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return state, mapKernelErr("inspect_interface_addrs", iface, ErrNetlink, err)
	}
	for _, a := range nlAddrs {
		if a.IPNet == nil {
			continue
		}
		if p, ok := ipNetToPrefix(*a.IPNet); ok {
			state.Addresses = append(state.Addresses, p)
		}
	}

	if state.IsWireGuard {
		dev, err := b.wg.Device(iface)
		if err != nil {
			return state, mapKernelErr("inspect_wireguard_device", iface, ErrWireGuardConfig, err)
		}
		state.ListenPort = dev.ListenPort
		var zero wgtypes.Key
		if dev.PublicKey != zero {
			state.PublicKey = dev.PublicKey.String()
		}
	}

	return state, nil
}

type netlinkOps interface {
	LinkByName(name string) (netlink.Link, error)
	LinkAdd(link netlink.Link) error
	LinkSetAlias(link netlink.Link, alias string) error
	LinkDel(link netlink.Link) error
}

// CreateInterface creates a new WireGuard interface tagged with MeshCore's ownership alias.
// It refuses to overwrite any pre-existing interface and rolls back on alias failure.
func (b *LinuxBackend) CreateInterface(ctx context.Context, iface string, mtu int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateInterfaceName(iface); err != nil {
		return err
	}
	if mtu != 0 && (mtu < 1280 || mtu > 65535) {
		return wrapBackendErr("create_interface", iface, ErrNetlink, fmt.Sprintf("mtu %d out of valid range (1280..65535)", mtu), nil)
	}
	return createManagedWireGuardLink(b.nl, iface, mtu)
}

func createManagedWireGuardLink(nl netlinkOps, iface string, mtu int) error {
	if _, err := nl.LinkByName(iface); err == nil {
		return wrapBackendErr("create_interface", iface, ErrInterfaceAlreadyExists, "refusing to overwrite existing interface", nil)
	} else if !isLinkNotFound(err) {
		return mapKernelErr("create_interface", iface, ErrNetlink, err)
	}

	link := &netlink.Wireguard{
		LinkAttrs: netlink.LinkAttrs{
			Name:  iface,
			MTU:   mtu,
			Alias: DefaultManagedAlias,
		},
	}
	if err := nl.LinkAdd(link); err != nil {
		if errors.Is(err, os.ErrExist) || errors.Is(err, syscall.EEXIST) {
			return wrapBackendErr("create_interface", iface, ErrInterfaceAlreadyExists, "interface already exists", err)
		}
		return mapKernelErr("create_interface", iface, ErrNetlink, err)
	}

	created, err := nl.LinkByName(iface)
	if err != nil {
		_ = nl.LinkDel(link)
		return mapKernelErr("create_interface_verify", iface, ErrNetlink, err)
	}
	if created.Attrs().Alias != DefaultManagedAlias {
		if err := nl.LinkSetAlias(created, DefaultManagedAlias); err != nil {
			_ = nl.LinkDel(created)
			return mapKernelErr("create_interface_alias", iface, ErrNetlink, err)
		}
	}
	return nil
}

// SetInterfaceMTU updates the MTU of a MeshCore-owned WireGuard interface.
func (b *LinuxBackend) SetInterfaceMTU(ctx context.Context, iface string, mtu int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if mtu < 1280 || mtu > 65535 {
		return wrapBackendErr("set_interface_mtu", iface, ErrNetlink, fmt.Sprintf("mtu %d out of valid range (1280..65535)", mtu), nil)
	}
	link, err := b.requireOwnedWireGuardLink("set_interface_mtu", iface)
	if err != nil {
		return err
	}
	if err := b.nl.LinkSetMTU(link, mtu); err != nil {
		return mapKernelErr("set_interface_mtu", iface, ErrNetlink, err)
	}
	return nil
}

// AssignAddresses ensures the given IPv4/IPv6 prefixes are assigned to the managed WireGuard interface.
func (b *LinuxBackend) AssignAddresses(ctx context.Context, iface string, addrs []netip.Prefix) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for i, p := range addrs {
		if !p.IsValid() || p.Bits() == 0 || p.Addr().IsUnspecified() || p.Addr().IsMulticast() {
			return wrapBackendErr("assign_addresses", iface, ErrNetlink, fmt.Sprintf("address[%d] is invalid", i), nil)
		}
	}

	link, err := b.requireOwnedWireGuardLink("assign_addresses", iface)
	if err != nil {
		return err
	}

	existing, err := b.nl.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return mapKernelErr("assign_addresses_list", iface, ErrNetlink, err)
	}
	have := make(map[netip.Prefix]struct{}, len(existing))
	for _, a := range existing {
		if a.IPNet == nil {
			continue
		}
		if p, ok := ipNetToPrefix(*a.IPNet); ok {
			have[p] = struct{}{}
		}
	}

	for _, want := range addrs {
		if _, ok := have[want]; ok {
			continue
		}
		ipNet := prefixToIPNet(want)
		nlAddr := &netlink.Addr{IPNet: &ipNet}
		if err := b.nl.AddrAdd(link, nlAddr); err != nil {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			return mapKernelErr("assign_addresses_add", iface, ErrNetlink, err)
		}
	}
	return nil
}

// SetInterfaceUp activates an owned WireGuard interface without altering firewall rules or routes.
func (b *LinuxBackend) SetInterfaceUp(ctx context.Context, iface string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	link, err := b.requireOwnedWireGuardLink("set_interface_up", iface)
	if err != nil {
		return err
	}
	if err := b.nl.LinkSetUp(link); err != nil {
		return mapKernelErr("set_interface_up", iface, ErrNetlink, err)
	}
	return nil
}

// ConfigureDevice applies local WireGuard private key and listen port settings to an owned interface.
func (b *LinuxBackend) ConfigureDevice(ctx context.Context, iface string, cfg DeviceConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cfg.ListenPort < 0 || cfg.ListenPort > 65535 {
		return wrapBackendErr("configure_device", iface, ErrWireGuardConfig, "listen port must be between 0 and 65535", nil)
	}
	if _, err := b.requireOwnedWireGuardLink("configure_device", iface); err != nil {
		return err
	}

	var wgCfg wgtypes.Config
	if cfg.PrivateKey != nil {
		k := cfg.PrivateKey.wgKey()
		wgCfg.PrivateKey = &k
	}
	if cfg.ListenPort > 0 {
		p := cfg.ListenPort
		wgCfg.ListenPort = &p
	}

	if err := b.wg.ConfigureDevice(iface, wgCfg); err != nil {
		return mapKernelErr("configure_device", iface, ErrWireGuardConfig, err)
	}
	return nil
}

// ApplyPeers adds, updates, and removes only the specified peers without resetting the interface
// or disturbing unrelated healthy peers.
func (b *LinuxBackend) ApplyPeers(ctx context.Context, iface string, peers []PeerSpec, removeKeys []string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := b.requireOwnedWireGuardLink("apply_peers", iface); err != nil {
		return err
	}

	peerCfgs, err := ToWireGuardPeerConfigsWithContext(ctx, peers, removeKeys)
	if err != nil {
		return wrapBackendErr("apply_peers", iface, ErrInvalidPeerConfig, "", err)
	}
	if len(peerCfgs) == 0 {
		return nil
	}

	if err := b.wg.ConfigureDevice(iface, wgtypes.Config{
		ReplacePeers: false,
		Peers:        peerCfgs,
	}); err != nil {
		return mapKernelErr("apply_peers", iface, ErrWireGuardConfig, err)
	}
	return nil
}

// ListPeers returns live WireGuard peer telemetry for an owned interface.
func (b *LinuxBackend) ListPeers(ctx context.Context, iface string) ([]PeerState, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := b.requireOwnedWireGuardLink("list_peers", iface); err != nil {
		return nil, err
	}

	dev, err := b.wg.Device(iface)
	if err != nil {
		return nil, mapKernelErr("list_peers", iface, ErrWireGuardConfig, err)
	}

	out := make([]PeerState, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		allowed := make([]netip.Prefix, 0, len(p.AllowedIPs))
		for _, n := range p.AllowedIPs {
			if prefix, ok := ipNetToPrefix(n); ok {
				allowed = append(allowed, prefix.Masked())
			}
		}
		ep := ""
		if p.Endpoint != nil {
			ep = p.Endpoint.String()
		}
		out = append(out, PeerState{
			PublicKey:                  p.PublicKey.String(),
			Endpoint:                   ep,
			AllowedIPs:                 allowed,
			PersistentKeepaliveSeconds: int(p.PersistentKeepaliveInterval.Seconds()),
			LastHandshake:              p.LastHandshakeTime,
			ReceiveBytes:               p.ReceiveBytes,
			TransmitBytes:              p.TransmitBytes,
		})
	}
	return out, nil
}

// DeleteInterface removes a MeshCore-owned WireGuard interface only when explicitly authorized.
func (b *LinuxBackend) DeleteInterface(ctx context.Context, iface string, opts DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !opts.Authorized {
		return wrapBackendErr("delete_interface", iface, ErrPermissionDenied, "explicit caller authorization is required to delete an interface", nil)
	}
	link, err := b.requireOwnedWireGuardLink("delete_interface", iface)
	if err != nil {
		return err
	}
	if err := b.nl.LinkDel(link); err != nil {
		return mapKernelErr("delete_interface", iface, ErrNetlink, err)
	}
	return nil
}

func (b *LinuxBackend) requireOwnedWireGuardLink(op, iface string) (netlink.Link, error) {
	if err := ValidateInterfaceName(iface); err != nil {
		return nil, err
	}
	link, err := b.nl.LinkByName(iface)
	if err != nil {
		if isLinkNotFound(err) {
			return nil, wrapBackendErr(op, iface, ErrInterfaceNotFound, "", err)
		}
		return nil, mapKernelErr(op, iface, ErrNetlink, err)
	}
	if link.Type() != "wireguard" {
		return nil, wrapBackendErr(op, iface, ErrInterfaceNotWireGuard, fmt.Sprintf("existing interface type is %q", link.Type()), nil)
	}
	if !IsManagedAlias(link.Attrs().Alias) {
		return nil, wrapBackendErr(op, iface, ErrOwnershipMismatch, "refusing to modify WireGuard interface not tagged as MeshCore-managed", nil)
	}
	return link, nil
}

func ipNetToPrefix(n net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	ones, bits := n.Mask.Size()
	if bits == 0 || (addr.Is4() && bits != 32) || (addr.Is6() && bits != 128) {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones), true
}

func isLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound) || errors.Is(err, os.ErrNotExist)
}

func mapKernelErr(op, iface string, fallbackKind error, err error) error {
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return wrapBackendErr(op, iface, ErrPermissionDenied, "insufficient privileges (CAP_NET_ADMIN required)", err)
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENODEV) {
		return wrapBackendErr(op, iface, ErrInterfaceNotFound, "", err)
	}
	return wrapBackendErr(op, iface, fallbackKind, "", err)
}
