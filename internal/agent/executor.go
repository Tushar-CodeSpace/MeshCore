package agent

import (
	"context"
	"log/slog"

	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

// ApplyResult records step-by-step execution outcomes so partial failures are observable.
type ApplyResult struct {
	InterfaceCreated   bool
	MTUUpdated         bool
	AddressesAssigned  bool
	DeviceConfigured   bool
	InterfaceActivated bool
	PeersApplied       bool
}

// Executor applies a reconciliation Plan to a wireguard.Backend.
type Executor struct {
	backend wireguard.Backend
	logger  *slog.Logger
}

// NewExecutor creates an Executor for the given WireGuard backend.
func NewExecutor(backend wireguard.Backend, logger *slog.Logger) *Executor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Executor{backend: backend, logger: logger}
}

// Apply executes only the operations scheduled in plan, in safe dependency order.
// Unknown peers are never deleted.
func (e *Executor) Apply(ctx context.Context, plan Plan, key *wireguard.PrivateKey) (ApplyResult, error) {
	var res ApplyResult
	if plan.IsNoOp() {
		return res, nil
	}

	if plan.CreateInterface {
		e.logger.Info("creating WireGuard interface", "interface", plan.Interface, "mtu", plan.CreateMTU)
		if err := e.backend.CreateInterface(ctx, plan.Interface, plan.CreateMTU); err != nil {
			return res, err
		}
		res.InterfaceCreated = true
	}

	if plan.SetMTU > 0 {
		e.logger.Info("updating interface MTU", "interface", plan.Interface, "mtu", plan.SetMTU)
		if err := e.backend.SetInterfaceMTU(ctx, plan.Interface, plan.SetMTU); err != nil {
			return res, err
		}
		res.MTUUpdated = true
	}

	if len(plan.MissingAddresses) > 0 {
		e.logger.Info("assigning interface addresses", "interface", plan.Interface, "count", len(plan.MissingAddresses))
		if err := e.backend.AssignAddresses(ctx, plan.Interface, plan.MissingAddresses); err != nil {
			return res, err
		}
		res.AddressesAssigned = true
	}

	if plan.ConfigureDevice {
		cfg := wireguard.DeviceConfig{
			ListenPort: plan.SetListenPort,
		}
		if plan.SetPrivateKey {
			cfg.PrivateKey = key
		}
		e.logger.Info("configuring WireGuard device", "interface", plan.Interface, "set_key", plan.SetPrivateKey, "listen_port", plan.SetListenPort)
		if err := e.backend.ConfigureDevice(ctx, plan.Interface, cfg); err != nil {
			return res, err
		}
		res.DeviceConfigured = true
	}

	if plan.SetInterfaceUp {
		e.logger.Info("activating WireGuard interface", "interface", plan.Interface)
		if err := e.backend.SetInterfaceUp(ctx, plan.Interface); err != nil {
			return res, err
		}
		res.InterfaceActivated = true
	}

	if len(plan.UpsertPeers) > 0 {
		e.logger.Info("applying WireGuard peer updates", "interface", plan.Interface, "peers", len(plan.UpsertPeers))
		if err := e.backend.ApplyPeers(ctx, plan.Interface, plan.UpsertPeers, nil); err != nil {
			return res, err
		}
		res.PeersApplied = true
	}

	return res, nil
}
