package agent

import (
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
)

// NewLogger builds a structured slog.Logger configured at level ("debug", "info", "warn", "error").
func NewLogger(level string, out io.Writer) *slog.Logger {
	var lv slog.LevelVar
	lv.Set(parseLogLevel(level))
	return NewLoggerWithLevelVar(&lv, out)
}

// NewLoggerWithLevelVar builds a structured slog.Logger backed by a mutable LevelVar
// so SIGHUP reloads can adjust log verbosity dynamically.
func NewLoggerWithLevelVar(levelVar *slog.LevelVar, out io.Writer) *slog.Logger {
	if out == nil {
		out = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: levelVar}
	if isTerminal(out) {
		return slog.New(slog.NewTextHandler(out, opts))
	}
	return slog.New(slog.NewJSONHandler(out, opts))
}

func parseLogLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// NotifySystemd sends a readiness/lifecycle notification to $NOTIFY_SOCKET if configured.
// It is a safe no-op when not running under systemd Type=notify.
func NotifySystemd(state string) {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" || state == "" {
		return
	}
	conn, err := net.Dial("unixgram", sock)
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(state))
}
