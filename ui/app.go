package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/bubbledouble/bubbledouble/pkg/api"
	"github.com/bubbledouble/bubbledouble/pkg/autostart"
	"github.com/bubbledouble/bubbledouble/pkg/ipcclient"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// App exposes BubbleDouble controls to the Wails v2 frontend.
type App struct {
	ctx    context.Context
	client *ipcclient.Client
}

func NewApp() *App {
	return &App{
		client: ipcclient.New(""),
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	startSystemTray(trayCallbacks{
		onOpen: func() {
			wailsRuntime.WindowShow(a.ctx)
			wailsRuntime.WindowUnminimise(a.ctx)
		},
		onQuit: func() {
			stopSystemTray()
			wailsRuntime.Quit(a.ctx)
		},
	})
}

func (a *App) shutdown(_ context.Context) {
	stopSystemTray()
}

func (a *App) callCtx() (context.Context, context.CancelFunc) {
	base := a.ctx
	if base == nil {
		base = context.Background()
	}
	return context.WithTimeout(base, 20*time.Second)
}

func (a *App) GetStatus() (api.HealthStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.HealthStatus
	if err := a.client.Call(ctx, "status.get", nil, &st); err != nil {
		return api.HealthStatus{
			State:     api.StateStopped,
			LastError: err.Error(),
		}, err
	}
	return st, nil
}

func (a *App) GetConfig() (api.Config, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var cfg api.Config
	err := a.client.Call(ctx, "config.get", nil, &cfg)
	return cfg, err
}

func (a *App) TestProxy(raw string) (api.ProxyTestResult, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var res api.ProxyTestResult
	err := a.client.Call(ctx, "proxy.test", api.SetProxyParams{Raw: raw}, &res)
	return res, err
}

func (a *App) SetProxy(raw string) (api.ProxyTestResult, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var res api.ProxyTestResult
	err := a.client.Call(ctx, "proxy.set", api.SetProxyParams{Raw: raw}, &res)
	return res, err
}

func (a *App) GetVLESSStatus() (api.VLESSStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.VLESSStatus
	err := a.client.Call(ctx, "vless.status", nil, &st)
	return st, err
}

func (a *App) ImportVLESS(raw string) (api.VLESSStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.VLESSStatus
	err := a.client.Call(ctx, "vless.import", api.ImportVLESSParams{Raw: raw}, &st)
	return st, err
}

func (a *App) SelectVLESS(nodeID string, enable bool) (api.VLESSStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.VLESSStatus
	err := a.client.Call(ctx, "vless.select", api.SelectVLESSParams{NodeID: nodeID, Enable: enable}, &st)
	return st, err
}

func (a *App) DisableVLESS() (api.VLESSStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.VLESSStatus
	err := a.client.Call(ctx, "vless.disable", nil, &st)
	return st, err
}

func (a *App) SetRoutingMode(mode string, proxyDetourVLESS bool) (api.VLESSStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.VLESSStatus
	err := a.client.Call(ctx, "routing.set_mode", api.SetRoutingModeParams{
		Mode:             api.RoutingMode(mode),
		ProxyDetourVLESS: &proxyDetourVLESS,
	}, &st)
	return st, err
}

func (a *App) SaveDirectExceptions(enabled bool, processes, domains []string, allowLAN bool) (api.Config, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var cfg api.Config
	err := a.client.Call(ctx, "config.set_direct", api.SetDirectParams{
		Enabled:         &enabled,
		DirectProcesses: processes,
		DirectDomains:   domains,
		AllowLAN:        &allowLAN,
	}, &cfg)
	return cfg, err
}

func (a *App) SaveVPNExceptions(enabled bool, processes, domains []string) (api.Config, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var cfg api.Config
	err := a.client.Call(ctx, "config.set_vpn_exceptions", api.SetVPNExceptionsParams{
		Enabled:      enabled,
		VPNProcesses: processes,
		VPNDomains:   domains,
	}, &cfg)
	return cfg, err
}

func (a *App) EnableIsolation() (api.HealthStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.HealthStatus
	err := a.client.Call(ctx, "service.enable", nil, &st)
	return st, err
}

func (a *App) DisableIsolation() (api.HealthStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var st api.HealthStatus
	err := a.client.Call(ctx, "service.disable", nil, &st)
	return st, err
}

func (a *App) RunDoctor() (api.DoctorReport, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var rep api.DoctorReport
	err := a.client.Call(ctx, "doctor.run", nil, &rep)
	return rep, err
}

func (a *App) GetConnections() ([]api.ConnectionInfo, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var conns []api.ConnectionInfo
	err := a.client.Call(ctx, "connections.list", nil, &conns)
	return conns, err
}

func (a *App) TailLogs(target string, lines int) ([]string, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var out []string
	err := a.client.Call(ctx, "logs.tail", api.TailLogsParams{Target: target, Lines: lines}, &out)
	return out, err
}

func (a *App) SaveProtectedApps(apps []api.ProtectedApp, watchdogKill bool, failThreshold int) (api.Config, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var cfg api.Config
	err := a.client.Call(ctx, "config.set_protected_apps", api.SetProtectedAppsParams{
		Apps:                  apps,
		WatchdogKillEnabled:   &watchdogKill,
		WatchdogFailThreshold: &failThreshold,
	}, &cfg)
	return cfg, err
}

func (a *App) GetAutostartStatus() (api.AutostartStatus, error) {
	uiEnabled, err := autostart.IsUIEnabled()
	st := api.AutostartStatus{
		UIEnabled: uiEnabled,
	}
	if err != nil {
		st.ServiceError = err.Error()
	}

	ctx, cancel := a.callCtx()
	defer cancel()
	var svcRes api.SetAutostartParams
	if svcErr := a.client.Call(ctx, "service.autostart_get", nil, &svcRes); svcErr != nil {
		st.ServiceError = svcErr.Error()
	} else {
		st.ServiceEnabled = svcRes.Enabled
	}
	return st, nil
}

func (a *App) SetUIAutostart(enabled bool) (api.AutostartStatus, error) {
	exePath, err := os.Executable()
	if err != nil {
		return api.AutostartStatus{}, fmt.Errorf("resolve executable path: %w", err)
	}
	if err := autostart.SetUIEnabled(enabled, exePath); err != nil {
		return api.AutostartStatus{}, err
	}
	return a.GetAutostartStatus()
}

func (a *App) SetServiceAutostart(enabled bool) (api.AutostartStatus, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var svcRes api.SetAutostartParams
	if err := a.client.Call(ctx, "service.autostart_set", api.SetAutostartParams{Enabled: enabled}, &svcRes); err != nil {
		return api.AutostartStatus{}, err
	}
	return a.GetAutostartStatus()
}

func (a *App) LaunchProtectedApp(appID string) (api.GatekeeperDecision, error) {
	ctx, cancel := a.callCtx()
	defer cancel()
	var dec api.GatekeeperDecision
	if err := a.client.Call(ctx, "gatekeeper.check", nil, &dec); err != nil {
		return api.GatekeeperDecision{Allowed: false, State: api.StateStopped, Reason: err.Error()}, err
	}
	if !dec.Allowed {
		return dec, nil
	}

	var cfg api.Config
	_ = a.client.Call(ctx, "config.get", nil, &cfg)

	exe := ""
	for _, app := range cfg.EffectiveProtectedApps() {
		if app.ID == appID {
			exe = app.LaunchPath
			break
		}
	}
	if exe == "" {
		exe = guessPresetExeUI(appID)
	}
	if exe == "" {
		dec.Allowed = false
		dec.Reason = fmt.Sprintf("Путь к исполняемому файлу для %q не задан — укажите его на вкладке «Защищённые приложения».", appID)
		return dec, nil
	}
	if err := exec.Command(exe).Start(); err != nil {
		dec.Allowed = false
		dec.Reason = fmt.Sprintf("Ошибка запуска %s: %v", exe, err)
		return dec, err
	}
	return dec, nil
}

func guessPresetExeUI(id string) string {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return ""
	}
	var candidates []string
	switch id {
	case "antigravity":
		candidates = []string{
			filepath.Join(localAppData, "Programs", "Antigravity", "Antigravity.exe"),
			filepath.Join(localAppData, "Antigravity", "Antigravity.exe"),
		}
	case "claude":
		candidates = []string{
			filepath.Join(localAppData, "AnthropicClaude", "claude.exe"),
			filepath.Join(localAppData, "Programs", "Claude", "Claude.exe"),
		}
	case "cursor":
		candidates = []string{
			filepath.Join(localAppData, "Programs", "cursor", "Cursor.exe"),
		}
	}
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return ""
}
