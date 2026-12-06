package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const (
	// DefaultSocketPath is the read-only Unix domain socket path for local CLI queries.
	DefaultSocketPath = "/run/meshcore/agent.sock"

	maxIPCRequestBytes = 1024
	maxIPCResponseBody = 1 << 20
)

// ErrAgentNotRunning indicates the local agent status socket is absent or unreachable.
var ErrAgentNotRunning = errors.New("meshcore-agent daemon is not running")

// IPCServer serves read-only agent status snapshots over a restricted Unix socket.
type IPCServer struct {
	socketPath string
	listener   net.Listener
	server     *http.Server
	logger     *slog.Logger
}

// StartIPCServer binds a Unix domain socket at socketPath with restrictive 0660 permissions.
func StartIPCServer(socketPath string, store *StatusStore, logger *slog.Logger) (*IPCServer, error) {
	if logger == nil {
		logger = slog.Default()
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("create socket directory %s: %w", dir, err)
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket file at %s", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, fmt.Errorf("remove stale socket %s: %w", socketPath, err)
		}
	}

	ln, err := listenUnixSocketSecure(socketPath, 0660)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		handleReadOnlyIPC(w, r, func() any { return store.Snapshot() })
	})
	mux.HandleFunc("/v1/interface", func(w http.ResponseWriter, r *http.Request) {
		handleReadOnlyIPC(w, r, func() any { return store.Snapshot().Interface })
	})
	mux.HandleFunc("/v1/peers", func(w http.ResponseWriter, r *http.Request) {
		handleReadOnlyIPC(w, r, func() any { return store.Snapshot().Peers })
	})

	srv := &http.Server{
		Handler:           mux,
		ReadTimeout:       2 * time.Second,
		ReadHeaderTimeout: 2 * time.Second,
		WriteTimeout:      2 * time.Second,
		IdleTimeout:       5 * time.Second,
		MaxHeaderBytes:    4096,
	}

	ipc := &IPCServer{
		socketPath: socketPath,
		listener:   ln,
		server:     srv,
		logger:     logger,
	}

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("status IPC server exited unexpectedly", "err", err)
		}
	}()

	return ipc, nil
}

// listenUnixSocketSecure binds a Unix domain socket inside an isolated 0700 temporary directory,
// applies the target permissions before publishing it via atomic rename, and cleans up the temp dir.
func listenUnixSocketSecure(socketPath string, perm os.FileMode) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	tmpDir, err := os.MkdirTemp(dir, ".meshcore-sock-")
	if err != nil {
		return nil, fmt.Errorf("create staging socket directory in %s: %w", dir, err)
	}
	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	tmpSock := filepath.Join(tmpDir, "agent.sock")
	ln, err := net.Listen("unix", tmpSock)
	if err != nil {
		return nil, fmt.Errorf("listen on unix socket %s: %w", socketPath, err)
	}
	if ul, ok := ln.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	if err := os.Chmod(tmpSock, perm); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("set permissions on %s: %w", socketPath, err)
	}
	if err := os.Rename(tmpSock, socketPath); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("publish unix socket %s: %w", socketPath, err)
	}
	_ = os.Remove(tmpDir)
	cleanupDir = false
	return ln, nil
}

func handleReadOnlyIPC(w http.ResponseWriter, r *http.Request, payloadFn func() any) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxIPCRequestBytes)
	if _, err := io.ReadAll(r.Body); err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(payloadFn())
}

// Close gracefully shuts down the Unix socket server and removes the socket file.
func (s *IPCServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := s.server.Shutdown(ctx)
	if rmErr := os.Remove(s.socketPath); rmErr != nil && !os.IsNotExist(rmErr) && err == nil {
		err = rmErr
	}
	return err
}

// QueryStatus fetches the current StatusSnapshot from a running agent over Unix IPC.
func QueryStatus(ctx context.Context, socketPath string) (StatusSnapshot, error) {
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(dialCtx, "unix", socketPath)
			},
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://meshcore.local/v1/status", nil)
	if err != nil {
		return StatusSnapshot{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return StatusSnapshot{}, fmt.Errorf("%w (%s)", ErrAgentNotRunning, socketPath)
		}
		return StatusSnapshot{}, fmt.Errorf("query agent status (%s): %w", socketPath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return StatusSnapshot{}, fmt.Errorf("agent status endpoint returned HTTP %d", resp.StatusCode)
	}

	var snap StatusSnapshot
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxIPCResponseBody))
	if err := dec.Decode(&snap); err != nil {
		return StatusSnapshot{}, fmt.Errorf("decode agent status: %w", err)
	}
	return snap, nil
}
