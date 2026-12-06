package agent

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// StatusSnapshot is a read-only, secret-free view of the autonomous agent's runtime state.
type StatusSnapshot struct {
	Version             string          `json:"version"`
	Status              string          `json:"status"`
	Health              string          `json:"health"`
	NodeName            string          `json:"node_name"`
	StartedAt           time.Time       `json:"started_at"`
	UptimeSeconds       int64           `json:"uptime_seconds"`
	Interface           InterfaceStatus `json:"interface"`
	PeerCount           int             `json:"peer_count"`
	UnknownPeerCount    int             `json:"unknown_peer_count"`
	Peers               []PeerStatus    `json:"peers"`
	LastReconcile       *time.Time      `json:"last_reconcile,omitempty"`
	LastSuccess         *time.Time      `json:"last_success,omitempty"`
	LastFailure         *time.Time      `json:"last_failure,omitempty"`
	LastError           string          `json:"last_error,omitempty"`
	ConsecutiveFailures int             `json:"consecutive_failures"`
}

// InterfaceStatus summarizes the managed WireGuard interface state.
type InterfaceStatus struct {
	Name       string   `json:"name"`
	Exists     bool     `json:"exists"`
	Up         bool     `json:"up"`
	Managed    bool     `json:"managed"`
	MTU        int      `json:"mtu"`
	ListenPort int      `json:"listen_port"`
	PublicKey  string   `json:"public_key,omitempty"`
	Addresses  []string `json:"addresses,omitempty"`
}

// PeerStatus summarizes a configured or observed WireGuard peer without secret material.
type PeerStatus struct {
	Name                       string     `json:"name,omitempty"`
	PublicKey                  string     `json:"public_key"`
	Endpoint                   string     `json:"endpoint,omitempty"`
	AllowedIPs                 []string   `json:"allowed_ips"`
	PersistentKeepaliveSeconds int        `json:"persistent_keepalive_seconds"`
	LastHandshake              *time.Time `json:"last_handshake,omitempty"`
	ReceiveBytes               int64      `json:"receive_bytes"`
	TransmitBytes              int64      `json:"transmit_bytes"`
	State                      string     `json:"state"`
}

// StatusStore maintains thread-safe read/write access to the agent's StatusSnapshot.
type StatusStore struct {
	mu        sync.RWMutex
	snap      StatusSnapshot
	reloadErr string
}

// NewStatusStore initializes a StatusStore with startup metadata.
func NewStatusStore(version, nodeName, iface string, startedAt time.Time) *StatusStore {
	return &StatusStore{
		snap: StatusSnapshot{
			Version:   version,
			Status:    "starting",
			Health:    "starting",
			NodeName:  nodeName,
			StartedAt: startedAt.UTC(),
			Interface: InterfaceStatus{Name: iface},
			Peers:     []PeerStatus{},
		},
	}
}

// Snapshot returns a copy of the current status with computed uptime.
func (s *StatusStore) Snapshot() StatusSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cp := s.snap
	if !cp.StartedAt.IsZero() {
		cp.UptimeSeconds = int64(time.Since(cp.StartedAt).Seconds())
		if cp.UptimeSeconds < 0 {
			cp.UptimeSeconds = 0
		}
	}
	cp.Interface.Addresses = append([]string(nil), s.snap.Interface.Addresses...)
	cp.Peers = make([]PeerStatus, len(s.snap.Peers))
	for i, p := range s.snap.Peers {
		p.AllowedIPs = append([]string(nil), p.AllowedIPs...)
		if p.LastHandshake != nil {
			t := *p.LastHandshake
			p.LastHandshake = &t
		}
		cp.Peers[i] = p
	}
	return cp
}

// SetLifecycle updates the high-level lifecycle state ("starting", "running", "stopping").
func (s *StatusStore) SetLifecycle(status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap.Status = status
}

// RecordSuccess updates status after a converged reconciliation or monitoring cycle.
func (s *StatusStore) RecordSuccess(desired DesiredState, actual ActualState, staleThreshold time.Duration, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := at.UTC()
	s.snap.NodeName = desired.NodeName
	s.snap.Status = "running"
	s.snap.LastReconcile = &ts
	s.snap.LastSuccess = &ts
	s.snap.ConsecutiveFailures = 0
	if s.reloadErr != "" {
		s.snap.Health = "degraded"
		s.snap.LastError = s.reloadErr
	} else {
		s.snap.Health = "healthy"
		s.snap.LastError = ""
	}

	s.applyActualLocked(desired, actual, staleThreshold, ts)
}

// RecordReloadSuccess clears any previous reload error.
func (s *StatusStore) RecordReloadSuccess() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reloadErr = ""
}

// RecordReloadFailure preserves existing runtime state while surfacing degraded reload health.
func (s *StatusStore) RecordReloadFailure(err error, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := at.UTC()
	s.snap.Health = "degraded"
	s.snap.LastFailure = &ts
	if err != nil {
		s.reloadErr = err.Error()
		s.snap.LastError = s.reloadErr
	}
}

// RecordFailure records a failed reconciliation attempt and preserves last known telemetry.
func (s *StatusStore) RecordFailure(desired DesiredState, actual *ActualState, staleThreshold time.Duration, err error, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := at.UTC()
	s.snap.NodeName = desired.NodeName
	s.snap.Health = "degraded"
	s.snap.LastReconcile = &ts
	s.snap.LastFailure = &ts
	s.snap.ConsecutiveFailures++
	if err != nil {
		s.snap.LastError = err.Error()
	}
	if actual != nil {
		s.applyActualLocked(desired, *actual, staleThreshold, ts)
	}
}

func (s *StatusStore) applyActualLocked(desired DesiredState, actual ActualState, staleThreshold time.Duration, now time.Time) {
	addrs := make([]string, 0, len(actual.Interface.Addresses))
	for _, a := range actual.Interface.Addresses {
		addrs = append(addrs, a.String())
	}
	s.snap.Interface = InterfaceStatus{
		Name:       actual.Interface.Name,
		Exists:     actual.Interface.Exists,
		Up:         actual.Interface.Up,
		Managed:    actual.Interface.Managed,
		MTU:        actual.Interface.MTU,
		ListenPort: actual.Interface.ListenPort,
		PublicKey:  actual.Interface.PublicKey,
		Addresses:  addrs,
	}

	nameByKey := make(map[string]string, len(desired.Peers))
	for _, dp := range desired.Peers {
		nameByKey[dp.PublicKey] = dp.Name
	}

	peers := make([]PeerStatus, 0, len(actual.Peers))
	unknown := 0
	for _, ap := range actual.Peers {
		name, known := nameByKey[ap.PublicKey]
		if !known {
			unknown++
		}
		allowed := make([]string, 0, len(ap.AllowedIPs))
		for _, p := range ap.AllowedIPs {
			allowed = append(allowed, p.String())
		}
		var hs *time.Time
		if !ap.LastHandshake.IsZero() {
			t := ap.LastHandshake.UTC()
			hs = &t
		}
		peers = append(peers, PeerStatus{
			Name:                       name,
			PublicKey:                  ap.PublicKey,
			Endpoint:                   ap.Endpoint,
			AllowedIPs:                 allowed,
			PersistentKeepaliveSeconds: ap.PersistentKeepaliveSeconds,
			LastHandshake:              hs,
			ReceiveBytes:               ap.ReceiveBytes,
			TransmitBytes:              ap.TransmitBytes,
			State:                      ClassifyPeerHandshake(ap.LastHandshake, staleThreshold, now),
		})
	}
	s.snap.Peers = peers
	s.snap.PeerCount = len(peers)
	s.snap.UnknownPeerCount = unknown
}

// FormatStatusText formats a StatusSnapshot for human-readable CLI output.
func FormatStatusText(s StatusSnapshot) string {
	var b strings.Builder
	b.WriteString("MeshCore Agent\n\n")
	fmt.Fprintf(&b, "Version:       %s\n", s.Version)
	fmt.Fprintf(&b, "Status:        %s\n", s.Status)
	fmt.Fprintf(&b, "Health:        %s\n", s.Health)
	fmt.Fprintf(&b, "Node:          %s\n", s.NodeName)
	fmt.Fprintf(&b, "Interface:     %s (%s)\n", s.Interface.Name, formatLinkState(s.Interface))
	if s.Interface.ListenPort > 0 {
		fmt.Fprintf(&b, "Listen Port:   %d\n", s.Interface.ListenPort)
	}
	fmt.Fprintf(&b, "Peers:         %d\n", s.PeerCount)
	if s.LastSuccess != nil {
		fmt.Fprintf(&b, "Last Sync:     %s\n", s.LastSuccess.Format(time.RFC3339))
	}
	if s.LastError != "" {
		fmt.Fprintf(&b, "Last Error:    %s\n", s.LastError)
	}
	return b.String()
}

func formatLinkState(iface InterfaceStatus) string {
	if !iface.Exists {
		return "MISSING"
	}
	if iface.Up {
		return "UP"
	}
	return "DOWN"
}
