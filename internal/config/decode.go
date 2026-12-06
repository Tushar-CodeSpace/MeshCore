package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const maxConfigSizeBytes = 1 << 20 // 1 MiB safety limit

// LoadFile reads, strictly decodes, and validates an agent configuration file.
// It rejects symlinks, non-regular files, special permission bits, and group/world-writable files.
// It does not read the referenced private key file or interact with live network interfaces.
func LoadFile(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, ValidationError{Field: "config", Reason: "configuration file path is required"}
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return Config{}, fmt.Errorf("stat config %s: %w", path, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return Config{}, fmt.Errorf("config %s must not be a symlink", path)
	}
	if !linfo.Mode().IsRegular() {
		return Config{}, fmt.Errorf("config %s must be a regular file", path)
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Config{}, fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return Config{}, fmt.Errorf("inspect config %s: %w", path, err)
	}
	mode := info.Mode()
	if !mode.IsRegular() {
		return Config{}, fmt.Errorf("config %s must be a regular file", path)
	}
	if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return Config{}, fmt.Errorf("config %s must not have setuid, setgid, or sticky permission bits", path)
	}
	if mode.Perm()&0022 != 0 {
		return Config{}, fmt.Errorf("config %s has insecure group/world-writable permissions (%04o)", path, mode.Perm())
	}
	if info.Size() > maxConfigSizeBytes {
		return Config{}, fmt.Errorf("config %s exceeds maximum allowed size (%d bytes)", path, maxConfigSizeBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxConfigSizeBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	if len(data) > maxConfigSizeBytes {
		return Config{}, fmt.Errorf("config %s exceeds maximum allowed size (%d bytes)", path, maxConfigSizeBytes)
	}
	return ParseAndValidate(data)
}

// ParseAndValidate strictly decodes JSON bytes and validates the resulting Config.
func ParseAndValidate(data []byte) (Config, error) {
	cfg, err := DecodeStrict(bytes.NewReader(data))
	if err != nil {
		return Config{}, err
	}
	if err := Validate(&cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// DecodeStrict parses JSON configuration from r while rejecting empty input,
// malformed syntax, non-object roots, duplicate keys, unknown fields, and trailing tokens.
func DecodeStrict(r io.Reader) (Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxConfigSizeBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > maxConfigSizeBytes {
		return Config{}, fmt.Errorf("configuration exceeds maximum allowed size (%d bytes)", maxConfigSizeBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return Config{}, ValidationError{Field: "config", Reason: "configuration is empty"}
	}
	if trimmed[0] != '{' {
		return Config{}, ValidationError{Field: "config", Reason: "top-level JSON value must be an object"}
	}

	if err := checkDuplicateJSONKeys(trimmed); err != nil {
		return Config{}, err
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode configuration: %w", err)
	}

	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, ValidationError{Field: "config", Reason: "unexpected trailing data after JSON object"}
	}

	return cfg, nil
}

func checkDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return scanJSONValue(dec, "")
}

func scanJSONValue(dec *json.Decoder, path string) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("parse configuration: %w", err)
	}
	return scanToken(dec, tok, path)
}

func scanToken(dec *json.Decoder, tok json.Token, path string) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("parse configuration object key: %w", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return ValidationError{Field: path, Reason: "expected string key in JSON object"}
			}
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if _, exists := seen[key]; exists {
				return ValidationError{Field: childPath, Reason: "duplicate JSON key"}
			}
			seen[key] = struct{}{}
			if err := scanJSONValue(dec, childPath); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return fmt.Errorf("parse configuration object end: %w", err)
		}
	case '[':
		idx := 0
		for dec.More() {
			childPath := fmt.Sprintf("%s[%d]", path, idx)
			if err := scanJSONValue(dec, childPath); err != nil {
				return err
			}
			idx++
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return fmt.Errorf("parse configuration array end: %w", err)
		}
	}
	return nil
}
