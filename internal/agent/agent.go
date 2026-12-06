package agent

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/Tushar-CodeSpace/MeshCore/internal/config"
	"github.com/Tushar-CodeSpace/MeshCore/internal/wireguard"
)

// Options configures an autonomous Agent instance.
type Options struct {
	ConfigPath   string
	Version      string
	SocketPath   string
	Backend      wireguard.Backend
	Logger       *slog.Logger
	NotifyFn     func(state string)
	BackoffMin   time.Duration
	BackoffMax   time.Duration
	TickInterval time.Duration // Optional override for tests; defaults to config reconcile_interval_seconds.
}

// Agent orchestrates autonomous WireGuard reconciliation, monitoring, reload, and recovery.
type Agent struct {
	opts        Options
	reconciler  *Reconciler
	status      *StatusStore
	backoff     *Backoff
	logger      *slog.Logger
	logLevelVar *slog.LevelVar
	notify      func(state string)

	mu             sync.RWMutex
	cfg            config.Config
	desired        DesiredState
	reconcileEvery time.Duration
	staleThreshold time.Duration

	notifyMu         sync.Mutex
	readySent        bool
	reloadingPending bool

	reloadCh chan struct{}
}

// New initializes an Agent by loading and validating its initial configuration.
// Invalid startup configuration fails closed before modifying any system state.
func New(opts Options) (*Agent, error) {
	if opts.Backend == nil {
		return nil, fmt.Errorf("wireguard backend is required")
	}
	if opts.ConfigPath == "" {
		opts.ConfigPath = config.DefaultConfigPath
	}
	if opts.Version == "" {
		opts.Version = "dev (M2)"
	}
	if opts.BackoffMin <= 0 {
		opts.BackoffMin = time.Second
	}
	if opts.BackoffMax < opts.BackoffMin {
		opts.BackoffMax = 60 * time.Second
	}

	cfg, err := config.LoadFile(opts.ConfigPath)
	if err != nil {
		return nil, fmt.Errorf("load initial configuration: %w", err)
	}
	desired, err := NewDesiredState(cfg)
	if err != nil {
		return nil, fmt.Errorf("build initial desired state: %w", err)
	}

	logger := opts.Logger
	var levelVar *slog.LevelVar
	if logger == nil {
		logLevel := config.DefaultLogLevel
		if cfg.Agent != nil && cfg.Agent.LogLevel != "" {
			logLevel = cfg.Agent.LogLevel
		}
		levelVar = &slog.LevelVar{}
		levelVar.Set(parseLogLevel(logLevel))
		logger = NewLoggerWithLevelVar(levelVar, os.Stderr)
	}
	notify := opts.NotifyFn
	if notify == nil {
		notify = NotifySystemd
	}

	interval, stale := operationalDurations(cfg, opts.TickInterval)

	return &Agent{
		opts:           opts,
		reconciler:     NewReconciler(opts.Backend, logger),
		status:         NewStatusStore(opts.Version, desired.NodeName, desired.Interface, time.Now().UTC()),
		backoff:        NewBackoff(opts.BackoffMin, opts.BackoffMax),
		logger:         logger,
		logLevelVar:    levelVar,
		notify:         notify,
		cfg:            cfg,
		desired:        desired,
		reconcileEvery: interval,
		staleThreshold: stale,
		reloadCh:       make(chan struct{}, 1),
	}, nil
}

// Status returns a read-only snapshot of the agent's current state.
func (a *Agent) Status() StatusSnapshot {
	return a.status.Snapshot()
}

// TriggerReload requests an asynchronous configuration reload (equivalent to SIGHUP).
func (a *Agent) TriggerReload() {
	select {
	case a.reloadCh <- struct{}{}:
	default:
	}
}

// Run executes initial reconciliation, starts the read-only status IPC server (if configured),
// and runs the monitoring/reconciliation loop until ctx is canceled or SIGINT/SIGTERM arrives.
// On shutdown, the WireGuard interface is intentionally left intact.
func (a *Agent) Run(ctx context.Context) error {
	runCtx, stopSignals := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()

	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)
	defer signal.Stop(sighupCh)

	var ipcServer *IPCServer
	if a.opts.SocketPath != "" {
		srv, err := StartIPCServer(a.opts.SocketPath, a.status, a.logger)
		if err != nil {
			return fmt.Errorf("start status IPC server: %w", err)
		}
		ipcServer = srv
		defer func() {
			if closeErr := ipcServer.Close(); closeErr != nil {
				a.logger.Warn("failed closing status IPC socket", "err", closeErr)
			}
		}()
	}

	a.logger.Info("MeshCore agent starting",
		"version", a.opts.Version,
		"node", a.desired.NodeName,
		"interface", a.desired.Interface,
		"reconcile_interval", a.reconcileEvery.String(),
	)

	a.status.SetLifecycle("running")
	nextDelay, converged := a.reconcileOnce(runCtx)
	if converged {
		a.completeReadyTransition()
	}

	timer := time.NewTimer(nextDelay)
	defer timer.Stop()

	for {
		select {
		case <-runCtx.Done():
			a.logger.Info("shutdown signal received; preserving active WireGuard interface", "interface", a.currentDesired().Interface)
			a.status.SetLifecycle("stopping")
			a.notify("STOPPING=1")
			return nil

		case <-sighupCh:
			if a.handleReload(runCtx) {
				delay, ok := a.reconcileOnce(runCtx)
				resetTimer(timer, delay)
				if ok {
					a.completeReadyTransition()
				}
			}

		case <-a.reloadCh:
			if a.handleReload(runCtx) {
				delay, ok := a.reconcileOnce(runCtx)
				resetTimer(timer, delay)
				if ok {
					a.completeReadyTransition()
				}
			}

		case <-timer.C:
			nextDelay, ok := a.reconcileOnce(runCtx)
			resetTimer(timer, nextDelay)
			if ok {
				a.completeReadyTransition()
			}
		}
	}
}

func (a *Agent) reconcileOnce(ctx context.Context) (time.Duration, bool) {
	if ctx.Err() != nil {
		return a.currentInterval(), false
	}
	desired := a.currentDesired()
	stale := a.currentStaleThreshold()
	interval := a.currentInterval()

	rep, err := a.reconciler.Reconcile(ctx, desired)
	now := time.Now().UTC()
	if err != nil {
		a.logger.Error("reconciliation failed",
			"interface", desired.Interface,
			"attempt", a.backoff.Attempts()+1,
			"err", err,
		)
		var actualPtr *ActualState
		if rep.Actual.Interface.Name != "" {
			actualPtr = &rep.Actual
		}
		a.status.RecordFailure(desired, actualPtr, stale, err, now)
		return a.backoff.Next(), false
	}

	a.backoff.Reset()
	a.status.RecordSuccess(desired, rep.Actual, stale, now)
	a.logger.Debug("reconciliation converged",
		"interface", desired.Interface,
		"operations", rep.OperationsCount,
		"peers", len(rep.Actual.Peers),
		"preserved_peers", rep.PreservedPeers,
		"unknown_peers", rep.UnknownPeers,
	)
	return interval, true
}

func (a *Agent) handleReload(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	a.logger.Info("reloading configuration", "path", a.opts.ConfigPath)

	newCfg, err := config.LoadFile(a.opts.ConfigPath)
	if err != nil {
		a.logger.Error("configuration reload failed; preserving last known-good configuration", "err", err)
		a.status.RecordReloadFailure(fmt.Errorf("reload failed (last known-good preserved): %w", err), time.Now().UTC())
		return false
	}
	newDesired, err := NewDesiredState(newCfg)
	if err != nil {
		a.logger.Error("desired state reload failed; preserving last known-good configuration", "err", err)
		a.status.RecordReloadFailure(fmt.Errorf("reload failed (last known-good preserved): %w", err), time.Now().UTC())
		return false
	}

	a.beginReloadTransition()

	interval, stale := operationalDurations(newCfg, a.opts.TickInterval)

	a.mu.Lock()
	a.cfg = newCfg
	a.desired = newDesired
	a.reconcileEvery = interval
	a.staleThreshold = stale
	a.mu.Unlock()

	if a.logLevelVar != nil && newCfg.Agent != nil && newCfg.Agent.LogLevel != "" {
		a.logLevelVar.Set(parseLogLevel(newCfg.Agent.LogLevel))
	}
	a.status.RecordReloadSuccess()

	a.logger.Info("configuration reloaded",
		"node", newDesired.NodeName,
		"interface", newDesired.Interface,
		"peers", len(newDesired.Peers),
	)
	return true
}

func (a *Agent) beginReloadTransition() {
	a.notifyMu.Lock()
	defer a.notifyMu.Unlock()
	if a.readySent && !a.reloadingPending {
		a.reloadingPending = true
		a.notify("RELOADING=1")
	}
}

func (a *Agent) completeReadyTransition() {
	a.notifyMu.Lock()
	defer a.notifyMu.Unlock()
	if !a.readySent || a.reloadingPending {
		a.notify("READY=1")
		a.readySent = true
		a.reloadingPending = false
	}
}

func (a *Agent) isReloadingPending() bool {
	a.notifyMu.Lock()
	defer a.notifyMu.Unlock()
	return a.reloadingPending
}

func (a *Agent) currentDesired() DesiredState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.desired
}

func (a *Agent) currentInterval() time.Duration {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.reconcileEvery
}

func (a *Agent) currentStaleThreshold() time.Duration {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.staleThreshold
}

func operationalDurations(cfg config.Config, override time.Duration) (time.Duration, time.Duration) {
	reconcileSec := config.DefaultReconcileIntervalSeconds
	staleSec := config.DefaultHandshakeStaleSeconds
	if cfg.Agent != nil {
		if cfg.Agent.ReconcileIntervalSeconds != nil {
			reconcileSec = *cfg.Agent.ReconcileIntervalSeconds
		}
		if cfg.Agent.HandshakeStaleSeconds != nil {
			staleSec = *cfg.Agent.HandshakeStaleSeconds
		}
	}
	interval := time.Duration(reconcileSec) * time.Second
	if override > 0 {
		interval = override
	}
	return interval, time.Duration(staleSec) * time.Second
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}
