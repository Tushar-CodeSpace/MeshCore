package agent

import "time"

// ClassifyPeerHandshake categorizes peer handshake freshness for observability.
// An idle or stale handshake does NOT imply a broken WireGuard configuration because
// WireGuard establishes handshakes lazily only when traffic is sent.
func ClassifyPeerHandshake(lastHandshake time.Time, staleThreshold time.Duration, now time.Time) string {
	if lastHandshake.IsZero() {
		return "never_connected"
	}
	if staleThreshold <= 0 {
		staleThreshold = 180 * time.Second
	}
	age := now.Sub(lastHandshake)
	if age < 0 {
		age = 0
	}
	if age <= staleThreshold {
		return "active"
	}
	if age <= 2*staleThreshold {
		return "idle"
	}
	return "stale"
}
