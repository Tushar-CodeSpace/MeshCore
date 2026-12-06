package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

// ReconcileReport summarizes the result of a single reconciliation cycle.
type ReconcileReport struct {
	StartedAt        time.Time
	CompletedAt      time.Time
	Duration         time.Duration
	Plan             Plan
	ApplyResult      ApplyResult
	Actual           ActualState
	Converged        bool
	OperationsCount  int
	PreservedPeers   int
	UnknownPeers     int
	VerificationPass bool
}

// Reconciler executes the full desired-state inspect -> plan -> apply -> verify pipeline.
type Reconciler struct {
	backend       wireguard.Backend
	executor      *Executor
	logger        *slog.Logger
	mu            sync.Mutex
	lastEndpoints map[string]string
	resolveFn     func(ctx context.Context, host string) ([]netip.Addr, error)
}

// NewReconciler constructs a Reconciler backed by the provided wireguard.Backend.
func NewReconciler(backend wireguard.Backend, logger *slog.Logger) *Reconciler {
	if logger == nil {
		logger = slog.Default()
	}
	return &Reconciler{
		backend:       backend,
		executor:      NewExecutor(backend, logger),
		logger:        logger,
		lastEndpoints: make(map[string]string),
		resolveFn:     lookupHostAddrs,
	}
}

// Inspect gathers the live kernel interface and peer state from the backend.
func (r *Reconciler) Inspect(ctx context.Context, iface string) (ActualState, error) {
	ifaceState, err := r.backend.InspectInterface(ctx, iface)
	if err != nil {
		if errors.Is(err, wireguard.ErrInterfaceNotFound) {
			return ActualState{
				Interface: wireguard.InterfaceState{Name: iface, Exists: false},
			}, nil
		}
		return ActualState{}, err
	}

	var peers []wireguard.PeerState
	if ifaceState.Exists && ifaceState.IsWireGuard && ifaceState.Managed {
		peers, err = r.backend.ListPeers(ctx, iface)
		if err != nil {
			return ActualState{Interface: ifaceState}, err
		}
	}

	return ActualState{
		Interface: ifaceState,
		Peers:     peers,
	}, nil
}

// Reconcile converges actual kernel state toward desired state and verifies post-conditions.
func (r *Reconciler) Reconcile(ctx context.Context, desired DesiredState) (ReconcileReport, error) {
	started := time.Now().UTC()
	report := ReconcileReport{
		StartedAt: started,
	}

	privKey, err := wireguard.LoadPrivateKey(desired.PrivateKeyFile)
	if err != nil {
		return report, fmt.Errorf("load node private key: %w", err)
	}
	expectedPubKey := privKey.PublicKey()

	actual, err := r.Inspect(ctx, desired.Interface)
	if err != nil {
		return report, fmt.Errorf("inspect actual state: %w", err)
	}
	report.Actual = actual

	planOpts := r.buildPlanOptions(ctx, desired)
	plan, err := BuildPlanWithOptions(desired, expectedPubKey, actual, planOpts)
	if err != nil {
		return report, fmt.Errorf("calculate reconciliation plan: %w", err)
	}
	report.Plan = plan
	report.OperationsCount = plan.OperationCount()
	report.PreservedPeers = len(plan.PreservedPeers)
	report.UnknownPeers = len(plan.UnknownPeers)

	if len(plan.UnknownPeers) > 0 {
		r.logger.Warn("preserving unmanaged peers present on managed interface",
			"interface", desired.Interface,
			"unknown_peer_count", len(plan.UnknownPeers),
		)
	}

	if plan.IsNoOp() {
		r.recordAppliedEndpoints(desired)
		report.Converged = true
		report.VerificationPass = true
		report.CompletedAt = time.Now().UTC()
		report.Duration = report.CompletedAt.Sub(started)
		return report, nil
	}

	applyRes, err := r.executor.Apply(ctx, plan, &privKey)
	report.ApplyResult = applyRes
	if err != nil {
		report.CompletedAt = time.Now().UTC()
		report.Duration = report.CompletedAt.Sub(started)
		return report, fmt.Errorf("apply reconciliation plan: %w", err)
	}

	r.recordAppliedEndpoints(desired)

	// Verify resulting state matches desired state.
	postActual, err := r.Inspect(ctx, desired.Interface)
	if err != nil {
		report.CompletedAt = time.Now().UTC()
		report.Duration = report.CompletedAt.Sub(started)
		return report, fmt.Errorf("verify actual state: %w", err)
	}
	report.Actual = postActual

	postOpts := r.buildPlanOptions(ctx, desired)
	postPlan, err := BuildPlanWithOptions(desired, expectedPubKey, postActual, postOpts)
	if err != nil {
		report.CompletedAt = time.Now().UTC()
		report.Duration = report.CompletedAt.Sub(started)
		return report, fmt.Errorf("verify convergence: %w", err)
	}
	if !postPlan.IsNoOp() {
		report.CompletedAt = time.Now().UTC()
		report.Duration = report.CompletedAt.Sub(started)
		return report, fmt.Errorf("post-apply state still has %d pending operations", postPlan.OperationCount())
	}

	report.Converged = true
	report.VerificationPass = true
	report.CompletedAt = time.Now().UTC()
	report.Duration = report.CompletedAt.Sub(started)
	return report, nil
}

func (r *Reconciler) buildPlanOptions(ctx context.Context, desired DesiredState) PlanOptions {
	r.mu.Lock()
	lastCopy := make(map[string]string, len(r.lastEndpoints))
	for k, v := range r.lastEndpoints {
		lastCopy[k] = v
	}
	resolveFn := r.resolveFn
	r.mu.Unlock()

	resolved := make(map[string][]netip.AddrPort)
	for _, p := range desired.Peers {
		if p.Endpoint == "" {
			continue
		}
		if _, err := netip.ParseAddrPort(p.Endpoint); err == nil {
			continue
		}
		host, portStr, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := resolveFn(resolveCtx, host)
		cancel()
		if err != nil || len(addrs) == 0 {
			continue
		}
		eps := make([]netip.AddrPort, 0, len(addrs))
		for _, a := range addrs {
			eps = append(eps, netip.AddrPortFrom(a.Unmap(), uint16(port)))
		}
		resolved[p.PublicKey] = eps
	}

	return PlanOptions{
		ResolvedEndpoints: resolved,
		LastEndpoints:     lastCopy,
	}
}

func (r *Reconciler) recordAppliedEndpoints(desired DesiredState) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range desired.Peers {
		r.lastEndpoints[p.PublicKey] = p.Endpoint
	}
}

func lookupHostAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := (&net.Resolver{}).LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip.IP); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}
