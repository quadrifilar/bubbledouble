package watchdog

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbledouble/bubbledouble/internal/bridge"
	"github.com/bubbledouble/bubbledouble/internal/singbox"
	"github.com/bubbledouble/bubbledouble/internal/wfp"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

// LogFunc logs watchdog state changes without secrets.
type LogFunc func(component, format string, args ...any)

// Dependencies supplies live component handles to Watchdog.
type Dependencies struct {
	GetConfig     func() api.Config
	GetProxyCreds func() *api.ProxyCredentials
	SingBox       *singbox.Runner
	WFP           *wfp.Manager
	Logf          LogFunc
}

// Watchdog periodically verifies the entire isolation chain (WFP + sing-box + Wintun + SOCKS5 auth/CONNECT)
// and terminates Antigravity's process tree immediately upon failure.
type Watchdog struct {
	deps Dependencies

	mu         sync.RWMutex
	status     api.HealthStatus
	consecFail int
	kills      atomic.Int64
}

func New(deps Dependencies) *Watchdog {
	if deps.Logf == nil {
		deps.Logf = func(string, string, ...any) {}
	}
	return &Watchdog{
		deps: deps,
		status: api.HealthStatus{
			State: api.StateStopped,
		},
	}
}

// Status returns a snapshot of the latest health check.
func (w *Watchdog) Status() api.HealthStatus {
	w.mu.RLock()
	defer w.mu.RUnlock()
	s := w.status
	s.WatchdogKills = w.kills.Load()
	return s
}

// Run executes health checks until ctx is cancelled.
func (w *Watchdog) Run(ctx context.Context) {
	w.CheckOnce(ctx)
	for {
		interval := time.Duration(w.deps.GetConfig().WatchdogIntervalSec) * time.Second
		if interval < time.Second {
			interval = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
			w.CheckOnce(ctx)
		}
	}
}

// CheckOnce runs a single synchronous verification cycle and updates HealthStatus.
func (w *Watchdog) CheckOnce(ctx context.Context) api.HealthStatus {
	cfg := w.deps.GetConfig()
	creds := w.deps.GetProxyCreds()

	st := api.HealthStatus{
		Enabled:     cfg.Enabled,
		LastCheckAt: time.Now(),
		RoutingMode: cfg.RoutingMode,
	}

	// 1. Always report live WFP, sing-box, and TUN state (even when cfg.Enabled is false).
	if w.deps.WFP != nil {
		if ws, err := w.deps.WFP.Status(); err == nil {
			st.WFPActive = ws.Active
			st.WFPFilterCount = ws.FilterCount
		} else {
			st.LastError = fmt.Sprintf("wfp status: %v", err)
		}
	}

	if w.deps.SingBox != nil {
		st.SingBoxRunning = w.deps.SingBox.Running()
	}
	if luid, err := singbox.LookupInterfaceLUID(api.TunInterface); err == nil && luid != 0 {
		st.TunPresent = true
		st.TunLUID = luid
	}

	if !cfg.Enabled {
		st.State = api.StateStopped
		if st.WFPActive {
			st.LastError = fmt.Sprintf("isolation disabled (warning: %d WFP filter(s) still active)", st.WFPFilterCount)
		} else {
			st.LastError = "isolation disabled"
		}
		w.setStatus(st, false, cfg)
		return st
	}

	// 3. Check upstream SOCKS5 with full auth + CONNECT handshake.
	if creds != nil && creds.Host != "" {
		st.ProxyConfigured = true
		st.ProxyHost = creds.Host
		st.ProxyPort = creds.Port

		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		lat, err := bridge.ProbeUpstream(probeCtx, *creds, cfg.WatchdogProbeTarget)
		cancel()
		if err == nil {
			st.ProxyAlive = true
			st.ProxyLatencyMs = lat.Milliseconds()
		} else {
			st.LastError = fmt.Sprintf("proxy probe failed: %v", err)
		}
	} else {
		st.LastError = "proxy credentials not configured"
	}

	healthy := st.WFPActive && st.SingBoxRunning && st.TunPresent && st.ProxyAlive
	if healthy {
		st.State = api.StateHealthy
		st.LastError = ""
	} else {
		st.State = api.StateUnhealthy
		if st.LastError == "" {
			switch {
			case !st.WFPActive:
				st.LastError = "WFP kill-switch sublayer inactive"
			case !st.SingBoxRunning:
				st.LastError = "sing-box process not running"
			case !st.TunPresent:
				st.LastError = "Wintun adapter not present"
			default:
				st.LastError = "isolation chain unhealthy"
			}
		}
	}

	w.setStatus(st, !healthy, cfg)
	return w.Status()
}

func (w *Watchdog) setStatus(st api.HealthStatus, failed bool, cfg api.Config) {
	w.mu.Lock()
	prevState := w.status.State
	if failed {
		w.consecFail++
	} else {
		w.consecFail = 0
	}
	shouldKill := failed && w.consecFail >= max(1, cfg.WatchdogFailThreshold)
	w.status = st
	w.mu.Unlock()

	if prevState != st.State {
		w.deps.Logf("watchdog", "state changed: %s -> %s (err=%q)", prevState, st.State, st.LastError)
	}

	if shouldKill {
		killProcs, killRegexes := cfg.ActiveKillableTargets()
		if len(killProcs) == 0 && len(killRegexes) == 0 {
			return
		}
		killed, err := KillProcessTree(killProcs, killRegexes)
		if err != nil {
			w.deps.Logf("watchdog", "error terminating protected app tree: %v", err)
		} else if killed > 0 {
			w.kills.Add(int64(killed))
			w.deps.Logf("watchdog", "isolation unhealthy (%s) — terminated %d protected process(es)", st.LastError, killed)
		}
	}
}
