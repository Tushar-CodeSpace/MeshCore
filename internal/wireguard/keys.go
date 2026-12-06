package wireguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func GenerateKeypair(dir string) error {
	if _, err := exec.LookPath("wg"); err != nil {
		return fmt.Errorf("wireguard-tools not found; install it first (Ubuntu: sudo apt install wireguard-tools)")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	private, err := exec.Command("wg", "genkey").Output()
	if err != nil {
		return fmt.Errorf("wg genkey: %w", err)
	}
	private = []byte(strings.TrimSpace(string(private)))
	if len(private) == 0 {
		return fmt.Errorf("wg genkey returned an empty key")
	}
	pubCmd := exec.Command("wg", "pubkey")
	pubCmd.Stdin = strings.NewReader(string(private) + "\n")
	public, err := pubCmd.Output()
	if err != nil {
		return fmt.Errorf("wg pubkey: %w", err)
	}
	if err := writeSecret(filepath.Join(dir, "private.key"), append(private, '\n')); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "public.key"), append([]byte(strings.TrimSpace(string(public))), '\n'), 0644); err != nil {
		return err
	}
	return nil
}

func writeSecret(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create private key (refusing to overwrite): %w", err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := f.Chmod(0600); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
