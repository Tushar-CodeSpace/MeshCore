package wireguard

import (
	"errors"
	"fmt"
)

var (
	// ErrInterfaceNotFound indicates the requested network interface does not exist.
	ErrInterfaceNotFound = errors.New("wireguard interface not found")

	// ErrInterfaceAlreadyExists indicates an interface with the target name already exists.
	ErrInterfaceAlreadyExists = errors.New("wireguard interface already exists")

	// ErrInterfaceNotWireGuard indicates the existing interface is not a WireGuard link.
	ErrInterfaceNotWireGuard = errors.New("interface is not of type wireguard")

	// ErrOwnershipMismatch indicates an existing interface lacks MeshCore ownership metadata or is reserved.
	ErrOwnershipMismatch = errors.New("interface ownership could not be verified")

	// ErrInvalidInterfaceName indicates an invalid or reserved Linux interface name.
	ErrInvalidInterfaceName = errors.New("invalid interface name")

	// ErrPermissionDenied indicates missing kernel privileges, insecure file permissions, or unauthorized operation.
	ErrPermissionDenied = errors.New("permission denied")

	// ErrInvalidKey indicates a missing, malformed, or disallowed WireGuard key.
	ErrInvalidKey = errors.New("invalid wireguard key")

	// ErrInvalidPeerConfig indicates invalid peer settings, endpoints, or AllowedIPs.
	ErrInvalidPeerConfig = errors.New("invalid peer configuration")

	// ErrNetlink indicates a Linux Netlink operation failure.
	ErrNetlink = errors.New("netlink operation failed")

	// ErrWireGuardConfig indicates a WireGuard device or peer configuration failure.
	ErrWireGuardConfig = errors.New("wireguard configuration failed")

	// ErrUnsupportedPlatform indicates the Linux WireGuard backend is unavailable on this OS.
	ErrUnsupportedPlatform = errors.New("wireguard backend is only supported on Linux")
)

// BackendError provides structured, secret-free context for backend failures.
type BackendError struct {
	Op        string
	Interface string
	Kind      error
	Detail    string
	Err       error
}

func (e *BackendError) Error() string {
	target := e.Interface
	if target == "" {
		target = "<none>"
	}
	switch {
	case e.Detail != "" && e.Err != nil:
		return fmt.Sprintf("wireguard %s (%s): %s: %v", e.Op, target, e.Detail, e.Err)
	case e.Detail != "":
		return fmt.Sprintf("wireguard %s (%s): %s", e.Op, target, e.Detail)
	case e.Err != nil:
		return fmt.Sprintf("wireguard %s (%s): %v", e.Op, target, e.Err)
	case e.Kind != nil:
		return fmt.Sprintf("wireguard %s (%s): %v", e.Op, target, e.Kind)
	default:
		return fmt.Sprintf("wireguard %s (%s)", e.Op, target)
	}
}

func (e *BackendError) Unwrap() []error {
	var errs []error
	if e.Kind != nil {
		errs = append(errs, e.Kind)
	}
	if e.Err != nil {
		errs = append(errs, e.Err)
	}
	return errs
}

func wrapBackendErr(op, iface string, kind error, detail string, err error) error {
	return &BackendError{
		Op:        op,
		Interface: iface,
		Kind:      kind,
		Detail:    detail,
		Err:       err,
	}
}
