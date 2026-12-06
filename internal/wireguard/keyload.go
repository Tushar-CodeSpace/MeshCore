package wireguard

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const maxPrivateKeyFileBytes = 256

// PrivateKey wraps a validated WireGuard private key while preventing accidental
// disclosure via fmt formatting, text marshaling, or structured logging.
type PrivateKey struct {
	key wgtypes.Key
}

// String implements fmt.Stringer without exposing key material.
func (k PrivateKey) String() string {
	return "[REDACTED]"
}

// GoString implements fmt.GoStringer without exposing key material.
func (k PrivateKey) GoString() string {
	return "wireguard.PrivateKey([REDACTED])"
}

// MarshalText implements encoding.TextMarshaler without exposing key material.
func (k PrivateKey) MarshalText() ([]byte, error) {
	return []byte("[REDACTED]"), nil
}

// LogValue implements slog.LogValuer without exposing key material.
func (k PrivateKey) LogValue() slog.Value {
	return slog.StringValue("[REDACTED]")
}

// PublicKey returns the base64-encoded WireGuard public key derived from this private key.
func (k PrivateKey) PublicKey() string {
	return k.key.PublicKey().String()
}

func (k PrivateKey) wgKey() wgtypes.Key {
	return k.key
}

// LoadPrivateKey loads and validates a WireGuard private key from path.
// It rejects symlinks, non-regular files, permissions looser than 0600, and invalid keys,
// and never includes key material in returned errors.
func LoadPrivateKey(path string) (PrivateKey, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(path) != path {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key path is required without surrounding whitespace", nil)
	}
	if strings.ContainsAny(path, "\x00\r\n") {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key path contains invalid control characters", nil)
	}

	linfo, err := os.Lstat(path)
	if err != nil {
		if os.IsPermission(err) {
			return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrPermissionDenied, "cannot stat private key file", err)
		}
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "cannot stat private key file", err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrPermissionDenied, "private key file must not be a symlink", nil)
	}
	if !linfo.Mode().IsRegular() {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key path must be a regular file", nil)
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if os.IsPermission(err) {
			return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrPermissionDenied, "cannot open private key file", err)
		}
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "cannot open private key file", err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "cannot inspect opened private key file", err)
	}
	mode := finfo.Mode()
	if !mode.IsRegular() {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key path must be a regular file", nil)
	}
	if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return PrivateKey{}, wrapBackendErr(
			"load_private_key",
			"",
			ErrPermissionDenied,
			"private key file must not have setuid, setgid, or sticky permission bits",
			nil,
		)
	}
	if perm := mode.Perm(); perm&0177 != 0 {
		return PrivateKey{}, wrapBackendErr(
			"load_private_key",
			"",
			ErrPermissionDenied,
			fmt.Sprintf("private key permissions %04o are too permissive (require 0600 or stricter)", perm),
			nil,
		)
	}
	if finfo.Size() > maxPrivateKeyFileBytes {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key file exceeds expected size", nil)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyFileBytes+1))
	if err != nil {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "cannot read private key file", err)
	}
	if len(raw) > maxPrivateKeyFileBytes {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key file exceeds expected size", nil)
	}

	line := strings.TrimSpace(string(raw))
	if line == "" || strings.ContainsAny(line, "\r\n \t") {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key file must contain a single base64 WireGuard key", nil)
	}

	key, err := wgtypes.ParseKey(line)
	if err != nil {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "invalid WireGuard private key encoding", nil)
	}
	var zero wgtypes.Key
	if key == zero {
		return PrivateKey{}, wrapBackendErr("load_private_key", "", ErrInvalidKey, "private key must not be all zeros", nil)
	}

	return PrivateKey{key: key}, nil
}

// ParsePublicKey validates and parses a base64-encoded WireGuard public key.
func ParsePublicKey(encoded string) (wgtypes.Key, error) {
	if encoded == "" || strings.TrimSpace(encoded) != encoded {
		return wgtypes.Key{}, wrapBackendErr("parse_public_key", "", ErrInvalidKey, "public key is required without surrounding whitespace", nil)
	}
	key, err := wgtypes.ParseKey(encoded)
	if err != nil {
		return wgtypes.Key{}, wrapBackendErr("parse_public_key", "", ErrInvalidKey, "invalid WireGuard public key format", nil)
	}
	var zero wgtypes.Key
	if key == zero {
		return wgtypes.Key{}, wrapBackendErr("parse_public_key", "", ErrInvalidKey, "public key must not be all zeros", nil)
	}
	return key, nil
}
