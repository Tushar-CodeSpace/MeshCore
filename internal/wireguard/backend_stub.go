//go:build !linux

package wireguard

import (
	"context"
	"net/netip"
)

// LinuxBackend is unavailable on non-Linux operating systems.
type LinuxBackend struct{}

// NewLinuxBackend returns ErrUnsupportedPlatform on non-Linux platforms.
func NewLinuxBackend() (*LinuxBackend, error) {
	return nil, wrapBackendErr("init", "", ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) InspectInterface(_ context.Context, iface string) (InterfaceState, error) {
	return InterfaceState{}, wrapBackendErr("inspect_interface", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) CreateInterface(_ context.Context, iface string, _ int) error {
	return wrapBackendErr("create_interface", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) SetInterfaceMTU(_ context.Context, iface string, _ int) error {
	return wrapBackendErr("set_interface_mtu", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) AssignAddresses(_ context.Context, iface string, _ []netip.Prefix) error {
	return wrapBackendErr("assign_addresses", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) SetInterfaceUp(_ context.Context, iface string) error {
	return wrapBackendErr("set_interface_up", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) ConfigureDevice(_ context.Context, iface string, _ DeviceConfig) error {
	return wrapBackendErr("configure_device", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) ApplyPeers(_ context.Context, iface string, _ []PeerSpec, _ []string) error {
	return wrapBackendErr("apply_peers", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) ListPeers(_ context.Context, iface string) ([]PeerState, error) {
	return nil, wrapBackendErr("list_peers", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) DeleteInterface(_ context.Context, iface string, _ DeleteOptions) error {
	return wrapBackendErr("delete_interface", iface, ErrUnsupportedPlatform, "", nil)
}

func (b *LinuxBackend) Close() error {
	return nil
}
