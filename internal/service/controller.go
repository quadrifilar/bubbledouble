package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bubbledouble/bubbledouble/internal/bridge"
	"github.com/bubbledouble/bubbledouble/internal/config"
	"github.com/bubbledouble/bubbledouble/internal/doctor"
	"github.com/bubbledouble/bubbledouble/internal/ipc"
	"github.com/bubbledouble/bubbledouble/internal/logging"
	"github.com/bubbledouble/bubbledouble/internal/secrets"
	"github.com/bubbledouble/bubbledouble/internal/singbox"
	"github.com/bubbledouble/bubbledouble/internal/subscription"
	"github.com/bubbledouble/bubbledouble/internal/watchdog"
	"github.com/bubbledouble/bubbledouble/internal/wfp"
	"github.com/bubbledouble/bubbledouble/pkg/api"
	"github.com/bubbledouble/bubbledouble/pkg/autostart"
)

// Options configures runtime service behavior and optional lab/VPS test flags.
type Options struct {
	DataDir           string
	MirrorStdout      bool
	TestAllowRDP      bool
	TestAllowRDPCIDRs []string
}

// Controller coordinates all runtime components of BubbleDoubleSvc.
type Controller struct {
	mu          sync.RWMutex
	cfgStore    *config.Store
	secStore    *secrets.Store
	cfg         api.Config
	sec         secrets.Bundle
	logger      *logging.RotatingWriter
	relay       *bridge.Relay
	singbox     *singbox.Runner
	xray        *singbox.Runner
	wfpMgr      *wfp.Manager
	watchdog    *watchdog.Watchdog
	ipcSrv      *ipc.Server
	serviceExe  string
	cancelWatch context.CancelFunc
	cliAllowRDP bool
	cliRDPCIDRs []string
}

func NewController(opts Options) (*Controller, error) {
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = api.ProgramDataDir
	}
	var mirror *os.File
	if opts.MirrorStdout {
		mirror = os.Stdout
	}
	logPath := filepath.Join(dataDir, "logs", "svc.log")
	logger, err := logging.NewRotatingWriter(logPath, mirror)
	if err != nil {
		return nil, fmt.Errorf("init logger: %w", err)
	}

	cfgStore := config.NewStore(dataDir)
	cfg, err := cfgStore.Load()
	if err != nil {
		logger.Logf("service", "warning loading config, using defaults: %v", err)
		cfg = api.DefaultConfig()
		cfg.DataDir = dataDir
	}

	secStore := secrets.NewStore(dataDir)
	sec, err := secStore.Load()
	if err != nil {
		logger.Logf("service", "warning loading secrets: %v", err)
	}
	secDirty := false
	if sec.ClashAPISecret == "" {
		sec.ClashAPISecret = randomHex(16)
		secDirty = true
	}
	for i := range sec.VLESSNodes {
		clean := sec.VLESSNodes[i].SafeName()
		if sec.VLESSNodes[i].Name != clean {
			sec.VLESSNodes[i].Name = clean
			secDirty = true
		}
	}
	if secDirty {
		_ = secStore.Save(sec)
	}
	registerLogSecrets(logger, sec)

	exePath, _ := os.Executable()

	c := &Controller{
		cfgStore:    cfgStore,
		secStore:    secStore,
		cfg:         cfg,
		sec:         sec,
		logger:      logger,
		relay:       bridge.NewRelay(cfg.RelaySocksAddr, cfg.RelayHTTPAddr, logger.Logf),
		singbox:     singbox.NewRunner(cfg.CoreDir, logger.Logf),
		xray:        singbox.NewXrayRunner(cfg.CoreDir, logger.Logf),
		wfpMgr:      wfp.NewManager(),
		ipcSrv:      ipc.NewServer(""),
		serviceExe:  exePath,
		cliAllowRDP: opts.TestAllowRDP,
		cliRDPCIDRs: opts.TestAllowRDPCIDRs,
	}

	if sec.Proxy != nil {
		c.relay.SetUpstream(sec.Proxy)
	}

	c.watchdog = watchdog.New(watchdog.Dependencies{
		GetConfig:     c.getConfig,
		GetProxyCreds: c.getProxyCreds,
		SingBox:       c.singbox,
		WFP:           c.wfpMgr,
		Logf:          logger.Logf,
	})

	c.registerIPC()
	return c, nil
}

func registerLogSecrets(logger *logging.RotatingWriter, sec secrets.Bundle) {
	if sec.Proxy != nil && sec.Proxy.Password != "" {
		logger.AddSecret(sec.Proxy.Password)
	}
	if sec.SubscriptionURL != "" {
		logger.AddSecret(sec.SubscriptionURL)
	}
	for _, n := range sec.VLESSNodes {
		if n.UUID != "" {
			logger.AddSecret(n.UUID)
		}
	}
	if sec.ClashAPISecret != "" {
		logger.AddSecret(sec.ClashAPISecret)
	}
}

func (c *Controller) Start(ctx context.Context) error {
	c.logger.Logf("service", "starting BubbleDoubleSvc (data=%s, core=%s)", c.cfg.DataDir, c.cfg.CoreDir)

	if err := c.relay.Start(); err != nil {
		return fmt.Errorf("start local relay: %w", err)
	}
	if err := c.ipcSrv.Start(ctx); err != nil {
		c.relay.Stop()
		return fmt.Errorf("start ipc server: %w", err)
	}

	if c.cfg.Enabled {
		if err := c.applyIsolation(ctx); err != nil {
			c.logger.Logf("service", "isolation startup error (fail-closed WFP remains active if applied): %v", err)
		}
	}

	wCtx, cancel := context.WithCancel(ctx)
	c.cancelWatch = cancel
	go c.watchdog.Run(wCtx)

	c.logger.Logf("service", "BubbleDoubleSvc ready")
	return nil
}

// Stop gracefully shuts down IPC, watchdog, sing-box, xray, and relay.
// NOTE: WFP persistent filters are intentionally LEFT ACTIVE on normal service stop/reboot
// to preserve fail-closed behavior; use DisableIsolation or emergency-reset to remove WFP.
func (c *Controller) Stop() {
	c.logger.Logf("service", "stopping BubbleDoubleSvc")
	if c.cancelWatch != nil {
		c.cancelWatch()
	}
	c.ipcSrv.Stop()
	c.singbox.Stop()
	c.xray.Stop()
	c.relay.Stop()
	_ = c.logger.Close()
}

func (c *Controller) buildWFPPolicy(cfg api.Config, creds *api.ProxyCredentials, activeVLESS *subscription.VLESSNode, tunLUID uint64) wfp.Policy {
	var proxyIP net.IP
	var proxyPort uint16
	if creds != nil && creds.Host != "" && !(cfg.VLESSEnabled && activeVLESS != nil && cfg.ProxyDetourVLESS) {
		proxyIP = resolveFirstIPv4(creds.Host)
		proxyPort = uint16(creds.Port)
	}

	var vlessExe string
	var vlessIP net.IP
	var vlessPort uint16
	if cfg.VLESSEnabled && activeVLESS != nil && activeVLESS.EffectiveServer() != "" {
		vlessIP = resolveFirstIPv4(activeVLESS.EffectiveServer())
		vlessPort = uint16(activeVLESS.Port)
		if activeVLESS.NeedsXray {
			vlessExe = c.xray.BinaryPath()
		} else {
			vlessExe = c.singbox.BinaryPath()
		}
	}

	hasDirectRules := cfg.UseDirectExceptions && (len(cfg.DirectProcesses) > 0 || len(cfg.DirectDomains) > 0)
	allowSingBoxDirect := hasDirectRules || cfg.RoutingMode == api.RoutingModeDirectDefault
	allowRDP, rdpCIDRs := c.effectiveRDPSettings(cfg)

	return wfp.Policy{
		ServiceExePath:     c.serviceExe,
		SingBoxExePath:     c.singbox.BinaryPath(),
		ProxyIP:            proxyIP,
		ProxyPort:          proxyPort,
		TunLUID:            tunLUID,
		AllowLAN:           cfg.AllowLAN,
		AllowSingBoxDirect: allowSingBoxDirect,
		BlockIPv6:          true,
		BlockPlainDNS:      true,
		VLESSEndpointExe:   vlessExe,
		VLESSIP:            vlessIP,
		VLESSPort:          vlessPort,
		AllowRDP:           allowRDP,
		AllowRDPCIDRs:      rdpCIDRs,
	}
}

func (c *Controller) applyIsolation(ctx context.Context) error {
	c.mu.RLock()
	cfg := c.cfg
	creds := c.sec.Proxy
	clashSecret := c.sec.ClashAPISecret
	activeVLESS := c.findActiveVLESSLocked()
	c.mu.RUnlock()

	allowRDP, rdpCIDRs := c.effectiveRDPSettings(cfg)
	if allowRDP {
		cfg.TestAllowRDP = true
		cfg.TestAllowRDPCIDRs = rdpCIDRs
		c.logger.Logf("service", "WARNING: TEST MODE RDP bypass enabled (cidrs=%v) — DO NOT USE IN PRODUCTION", rdpCIDRs)
	}

	c.relay.SetBypassTUN(!(cfg.VLESSEnabled && activeVLESS != nil && cfg.ProxyDetourVLESS))

	// Step 1: Apply fail-closed WFP BEFORE starting TUN (no leak window during startup).
	prePolicy := c.buildWFPPolicy(cfg, creds, activeVLESS, 0)
	if err := c.wfpMgr.Apply(prePolicy); err != nil {
		c.logger.Logf("wfp", "failed to apply pre-TUN WFP policy: %v", err)
	} else {
		c.logger.Logf("wfp", "applied pre-TUN fail-closed WFP sublayer (proxy=%v:%d, vless=%v:%d)",
			prePolicy.ProxyIP, prePolicy.ProxyPort, prePolicy.VLESSIP, prePolicy.VLESSPort)
	}

	// Step 1b: Start optional xray.exe only if active VLESS node requires it (e.g. xhttp).
	c.xray.Stop()
	if cfg.VLESSEnabled && activeVLESS != nil && activeVLESS.NeedsXray {
		xrayCfgPath, err := singbox.WriteXrayConfig(cfg.DataDir, *activeVLESS)
		if err != nil {
			return fmt.Errorf("write xray config: %w", err)
		}
		if err := c.xray.Start(xrayCfgPath); err != nil {
			return fmt.Errorf("start xray.exe for %s transport: %w", activeVLESS.Transport, err)
		}
	}

	// Step 2: Generate sing-box runtime config and start sing-box.exe.
	cfgPath, err := singbox.WriteRuntimeConfig(cfg, clashSecret, activeVLESS)
	if err != nil {
		return fmt.Errorf("write sing-box config: %w", err)
	}
	c.singbox.Stop()
	if err := c.singbox.Start(cfgPath); err != nil {
		return fmt.Errorf("start sing-box: %w", err)
	}

	// Step 3: Wait for Wintun adapter LUID and atomically permit Wintun egress in WFP.
	luid, err := singbox.WaitForTunLUID(ctx, api.TunInterface, 10*time.Second)
	if err != nil {
		return fmt.Errorf("wait for Wintun LUID: %w", err)
	}
	prePolicy.TunLUID = luid
	if err := c.wfpMgr.Apply(prePolicy); err != nil {
		return fmt.Errorf("apply post-TUN WFP policy: %w", err)
	}
	c.logger.Logf("wfp", "updated WFP sublayer with Wintun LUID=0x%x", luid)
	return nil
}

func (c *Controller) disableIsolation() error {
	c.mu.Lock()
	c.cfg.Enabled = false
	_ = c.cfgStore.Save(c.cfg)
	c.mu.Unlock()

	c.singbox.Stop()
	c.xray.Stop()
	if err := c.wfpMgr.RemoveAll(); err != nil {
		return fmt.Errorf("remove WFP sublayer: %w", err)
	}
	c.logger.Logf("service", "isolation disabled and WFP sublayer removed")
	return nil
}

func (c *Controller) registerIPC() {
	c.ipcSrv.Handle("status.get", func(ctx context.Context, _ []byte) (any, error) {
		st := c.watchdog.Status()
		c.mu.RLock()
		st.Enabled = c.cfg.Enabled
		st.WatchdogKillEnabled = c.cfg.WatchdogKillEnabled
		st.ProtectedAppNames = c.cfg.ActiveProtectedNames()
		st.VLESSEnabled = c.cfg.VLESSEnabled
		st.ProxyDetourVLESS = c.cfg.ProxyDetourVLESS
		st.UseVPNExceptions = c.cfg.UseVPNExceptions
		st.VPNExceptionCount = len(c.cfg.EffectiveVPNProcesses()) + len(c.cfg.VPNDomains)
		st.UseDirectExceptions = c.cfg.UseDirectExceptions
		st.DirectExceptionCount = len(c.cfg.DirectProcesses) + len(c.cfg.DirectDomains)
		if n := c.findActiveVLESSLocked(); n != nil {
			st.VLESSNodeName = n.SafeName()
			st.VLESSServer = fmt.Sprintf("%s:%d", n.Server, n.Port)
		}
		c.mu.RUnlock()
		return st, nil
	})

	c.ipcSrv.Handle("config.get", func(ctx context.Context, _ []byte) (any, error) {
		return c.getConfig(), nil
	})

	c.ipcSrv.Handle("gatekeeper.check", func(ctx context.Context, _ []byte) (any, error) {
		st := c.watchdog.CheckOnce(ctx)
		if st.State == api.StateHealthy {
			return api.GatekeeperDecision{
				Allowed: true,
				State:   st.State,
				Reason:  fmt.Sprintf("Chain healthy (proxy %s:%d, latency %dms)", st.ProxyHost, st.ProxyPort, st.ProxyLatencyMs),
			}, nil
		}
		return api.GatekeeperDecision{
			Allowed: false,
			State:   st.State,
			Reason:  st.LastError,
		}, nil
	})

	c.ipcSrv.Handle("proxy.test", func(ctx context.Context, raw []byte) (any, error) {
		creds, err := parseSetProxyParams(raw)
		if err != nil {
			return api.ProxyTestResult{OK: false, Error: err.Error()}, nil
		}
		probeIP := resolveFirstIPv4(creds.Host)
		if probeIP == nil {
			return api.ProxyTestResult{OK: false, Error: fmt.Sprintf("cannot resolve IPv4 for proxy host %q", creds.Host)}, nil
		}

		// Temporarily permit the candidate proxy IP:port in WFP alongside the existing proxy
		// so test-proxy succeeds even while fail-closed WFP + TUN are active.
		c.mu.RLock()
		wasEnabled := c.cfg.Enabled
		oldCfg := c.cfg
		oldSec := c.sec
		activeVLESS := c.findActiveVLESSLocked()
		c.mu.RUnlock()

		if wasEnabled {
			luid, _ := singbox.LookupInterfaceLUID(api.TunInterface)
			pol := c.buildWFPPolicy(oldCfg, oldSec.Proxy, activeVLESS, luid)
			pol.ExtraProxyIP = probeIP
			pol.ExtraProxyPort = uint16(creds.Port)
			_ = c.wfpMgr.Apply(pol)
			defer func() {
				luid2, _ := singbox.LookupInterfaceLUID(api.TunInterface)
				_ = c.wfpMgr.Apply(c.buildWFPPolicy(oldCfg, oldSec.Proxy, activeVLESS, luid2))
			}()
		}

		tCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		exitIP, lat, err := bridge.ProbeExitIP(tCtx, creds)
		if err != nil {
			return api.ProxyTestResult{OK: false, Error: err.Error()}, nil
		}
		return api.ProxyTestResult{
			OK:        true,
			ExitIP:    exitIP,
			LatencyMs: lat.Milliseconds(),
		}, nil
	})

	c.ipcSrv.Handle("proxy.set", func(ctx context.Context, raw []byte) (any, error) {
		creds, err := parseSetProxyParams(raw)
		if err != nil {
			return nil, err
		}
		newIP := resolveFirstIPv4(creds.Host)
		if newIP == nil {
			return nil, fmt.Errorf("cannot resolve IPv4 for proxy host %q", creds.Host)
		}
		c.logger.AddSecret(creds.Password)

		c.mu.RLock()
		wasEnabled := c.cfg.Enabled
		oldCfg := c.cfg
		oldSec := c.sec
		activeVLESS := c.findActiveVLESSLocked()
		c.mu.RUnlock()

		if wasEnabled {
			luid, _ := singbox.LookupInterfaceLUID(api.TunInterface)
			pol := c.buildWFPPolicy(oldCfg, oldSec.Proxy, activeVLESS, luid)
			pol.ExtraProxyIP = newIP
			pol.ExtraProxyPort = uint16(creds.Port)
			_ = c.wfpMgr.Apply(pol)
		}

		tCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		exitIP, lat, probeErr := bridge.ProbeExitIP(tCtx, creds)
		cancel()
		if probeErr != nil {
			if wasEnabled {
				luid, _ := singbox.LookupInterfaceLUID(api.TunInterface)
				_ = c.wfpMgr.Apply(c.buildWFPPolicy(oldCfg, oldSec.Proxy, activeVLESS, luid))
			}
			return nil, fmt.Errorf("pre-flight proxy verification failed (current config unchanged): %w", probeErr)
		}

		c.mu.Lock()
		c.cfg.ProxyHost = creds.Host
		c.cfg.ProxyPort = creds.Port
		cp := creds
		c.sec.Proxy = &cp
		cfgCopy := c.cfg
		secCopy := c.sec
		c.mu.Unlock()

		if err := c.secStore.Save(secCopy); err != nil {
			return nil, fmt.Errorf("save encrypted secrets: %w", err)
		}
		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, fmt.Errorf("save config: %w", err)
		}
		c.relay.SetUpstream(&creds)
		c.logger.Logf("service", "proxy updated to %s (verified exit IP=%s, %dms)", creds.Redacted(), exitIP, lat.Milliseconds())

		if cfgCopy.Enabled {
			if err := c.applyIsolation(ctx); err != nil {
				return nil, fmt.Errorf("apply updated isolation: %w", err)
			}
		}

		return api.ProxyTestResult{
			OK:        true,
			ExitIP:    exitIP,
			LatencyMs: lat.Milliseconds(),
		}, nil
	})

	// Phase 2: VLESS / PaperVPN subscription management & Telegram routing.
	c.ipcSrv.Handle("vless.status", func(ctx context.Context, _ []byte) (any, error) {
		c.mu.RLock()
		defer c.mu.RUnlock()
		return c.vlessStatusLocked(), nil
	})

	c.ipcSrv.Handle("vless.import", func(ctx context.Context, raw []byte) (any, error) {
		var p api.ImportVLESSParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		rawStr := strings.TrimSpace(p.Raw)
		if rawStr == "" {
			return nil, fmt.Errorf("empty subscription URL or vless:// URI")
		}
		c.logger.AddSecret(rawStr)

		// If proxy credentials are configured, fetch subscription through the SOCKS5 proxy so
		// importing works even while fail-closed WFP default-deny is active!
		var transport *http.Transport
		if creds := c.getProxyCreds(); creds != nil && creds.Host != "" {
			cp := *creds
			transport = &http.Transport{
				DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
					h, portStr, err := net.SplitHostPort(addr)
					if err != nil {
						return nil, err
					}
					port, err := strconv.Atoi(portStr)
					if err != nil {
						return nil, err
					}
					return bridge.DialUpstreamWithRetries(dialCtx, cp, h, port, 2)
				},
				DisableKeepAlives: true,
			}
		}

		nodes, err := subscription.FetchOrParse(ctx, rawStr, transport)
		if err != nil {
			return nil, err
		}

		// Pre-resolve VLESS hostnames to IPv4 (via DoH over proxy if needed) so WFP & TUN work across reboots without UDP:53.
		creds := c.getProxyCreds()
		for i := range nodes {
			if ip := net.ParseIP(nodes[i].Server); ip != nil && ip.To4() != nil {
				nodes[i].ResolvedIP = ip.To4().String()
			} else if resolved := resolveHostIPv4Smart(ctx, creds, nodes[i].Server); resolved != nil {
				nodes[i].ResolvedIP = resolved.String()
			}
		}

		c.mu.Lock()
		if strings.HasPrefix(strings.ToLower(rawStr), "http://") || strings.HasPrefix(strings.ToLower(rawStr), "https://") {
			c.sec.SubscriptionURL = rawStr
		}
		c.sec.VLESSNodes = nodes
		if c.cfg.ActiveVLESSNodeID == "" || c.findActiveVLESSLocked() == nil {
			c.cfg.ActiveVLESSNodeID = nodes[0].ID
		}
		registerLogSecrets(c.logger, c.sec)
		secCopy := c.sec
		cfgCopy := c.cfg
		st := c.vlessStatusLocked()
		c.mu.Unlock()

		if err := c.secStore.Save(secCopy); err != nil {
			return nil, fmt.Errorf("save encrypted VLESS secrets: %w", err)
		}
		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, fmt.Errorf("save config: %w", err)
		}
		c.logger.Logf("vless", "imported %d VLESS node(s) into DPAPI storage", len(nodes))
		return st, nil
	})

	c.ipcSrv.Handle("vless.select", func(ctx context.Context, raw []byte) (any, error) {
		var p api.SelectVLESSParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		c.mu.Lock()
		idx := -1
		for i, n := range c.sec.VLESSNodes {
			if n.ID == p.NodeID {
				idx = i
				break
			}
		}
		if idx == -1 {
			c.mu.Unlock()
			return nil, fmt.Errorf("VLESS node %q not found", p.NodeID)
		}
		nodeHost := c.sec.VLESSNodes[idx].Server
		needResolve := c.sec.VLESSNodes[idx].ResolvedIP == ""
		c.mu.Unlock()

		if needResolve {
			if ip := resolveHostIPv4Smart(ctx, c.getProxyCreds(), nodeHost); ip != nil {
				c.mu.Lock()
				if idx < len(c.sec.VLESSNodes) && c.sec.VLESSNodes[idx].ID == p.NodeID {
					c.sec.VLESSNodes[idx].ResolvedIP = ip.String()
					_ = c.secStore.Save(c.sec)
				}
				c.mu.Unlock()
			}
		}

		c.mu.Lock()
		c.cfg.ActiveVLESSNodeID = p.NodeID
		c.cfg.VLESSEnabled = p.Enable
		if p.Enable {
			c.cfg.UseVPNExceptions = true
		}
		cfgCopy := c.cfg
		st := c.vlessStatusLocked()
		c.mu.Unlock()

		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, err
		}
		if cfgCopy.Enabled {
			if err := c.applyIsolation(ctx); err != nil {
				return nil, fmt.Errorf("apply VLESS routing: %w", err)
			}
		}
		return st, nil
	})

	c.ipcSrv.Handle("vless.disable", func(ctx context.Context, _ []byte) (any, error) {
		c.mu.Lock()
		c.cfg.VLESSEnabled = false
		c.cfg.RoutingMode = api.RoutingModeAllProxy
		c.cfg.ProxyDetourVLESS = false
		cfgCopy := c.cfg
		st := c.vlessStatusLocked()
		c.mu.Unlock()

		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, err
		}
		if cfgCopy.Enabled {
			if err := c.applyIsolation(ctx); err != nil {
				return nil, err
			}
		}
		return st, nil
	})

	c.ipcSrv.Handle("routing.set_mode", func(ctx context.Context, raw []byte) (any, error) {
		var p api.SetRoutingModeParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		if p.Mode != api.RoutingModeAllProxy && p.Mode != api.RoutingModeSplitVLESS && p.Mode != api.RoutingModeDirectDefault {
			return nil, fmt.Errorf("unsupported routing mode %q (use all_proxy, split_vless, or direct_default)", p.Mode)
		}
		c.mu.Lock()
		if p.Mode == api.RoutingModeSplitVLESS && (!c.cfg.VLESSEnabled || c.findActiveVLESSLocked() == nil) {
			c.mu.Unlock()
			return nil, fmt.Errorf("split_vless mode requires an active Xray VPN node")
		}
		c.cfg.RoutingMode = p.Mode
		if p.ProxyDetourVLESS != nil {
			c.cfg.ProxyDetourVLESS = *p.ProxyDetourVLESS
		}
		cfgCopy := c.cfg
		st := c.vlessStatusLocked()
		c.mu.Unlock()

		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, err
		}
		if cfgCopy.Enabled {
			if err := c.applyIsolation(ctx); err != nil {
				return nil, err
			}
		}
		return st, nil
	})

	c.ipcSrv.Handle("config.set_protected_apps", func(ctx context.Context, raw []byte) (any, error) {
		var p api.SetProtectedAppsParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		c.mu.Lock()
		candidate := c.cfg
		candidate.ProtectedApps = p.Apps
		if p.WatchdogKillEnabled != nil {
			candidate.WatchdogKillEnabled = *p.WatchdogKillEnabled
		}
		if p.WatchdogFailThreshold != nil {
			candidate.WatchdogFailThreshold = *p.WatchdogFailThreshold
		}
		if err := candidate.Validate(); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		c.cfg = candidate
		cfgCopy := c.cfg
		c.mu.Unlock()

		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, err
		}
		if cfgCopy.Enabled {
			if err := c.applyIsolation(ctx); err != nil {
				return nil, err
			}
		}
		return cfgCopy, nil
	})

	c.ipcSrv.Handle("config.set_vpn_exceptions", func(ctx context.Context, raw []byte) (any, error) {
		var p api.SetVPNExceptionsParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		c.mu.Lock()
		if err := c.cfg.ValidateVPNExceptionsForConfig(p.VPNProcesses, p.VPNDomains); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		c.cfg.UseVPNExceptions = p.Enabled
		c.cfg.VPNProcesses = p.VPNProcesses
		c.cfg.VPNDomains = p.VPNDomains
		if p.Enabled && c.findActiveVLESSLocked() != nil {
			c.cfg.VLESSEnabled = true
		}
		cfgCopy := c.cfg
		c.mu.Unlock()

		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, err
		}
		if cfgCopy.Enabled {
			if err := c.applyIsolation(ctx); err != nil {
				return nil, err
			}
		}
		return cfgCopy, nil
	})

	c.ipcSrv.Handle("config.set_direct", func(ctx context.Context, raw []byte) (any, error) {
		var p api.SetDirectParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		c.mu.Lock()
		if err := c.cfg.ValidateDirectExceptionsForConfig(p.DirectProcesses, p.DirectDomains); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		if p.Enabled != nil {
			c.cfg.UseDirectExceptions = *p.Enabled
		} else {
			c.cfg.UseDirectExceptions = len(p.DirectProcesses) > 0 || len(p.DirectDomains) > 0
		}
		c.cfg.DirectProcesses = p.DirectProcesses
		c.cfg.DirectDomains = p.DirectDomains
		if p.AllowLAN != nil {
			c.cfg.AllowLAN = *p.AllowLAN
		}
		cfgCopy := c.cfg
		c.mu.Unlock()

		if err := c.cfgStore.Save(cfgCopy); err != nil {
			return nil, err
		}
		if cfgCopy.Enabled {
			if err := c.applyIsolation(ctx); err != nil {
				return nil, err
			}
		}
		return cfgCopy, nil
	})

	c.ipcSrv.Handle("service.enable", func(ctx context.Context, _ []byte) (any, error) {
		c.mu.Lock()
		c.cfg.Enabled = true
		_ = c.cfgStore.Save(c.cfg)
		c.mu.Unlock()
		if err := c.applyIsolation(ctx); err != nil {
			return nil, err
		}
		return c.watchdog.CheckOnce(ctx), nil
	})

	c.ipcSrv.Handle("service.disable", func(ctx context.Context, _ []byte) (any, error) {
		if err := c.disableIsolation(); err != nil {
			return nil, err
		}
		return c.watchdog.CheckOnce(ctx), nil
	})

	c.ipcSrv.Handle("service.autostart_get", func(ctx context.Context, _ []byte) (any, error) {
		enabled, err := autostart.IsServiceAutoStart(api.ServiceName)
		if err != nil {
			return nil, err
		}
		return api.SetAutostartParams{Enabled: enabled}, nil
	})

	c.ipcSrv.Handle("service.autostart_set", func(ctx context.Context, raw []byte) (any, error) {
		var p api.SetAutostartParams
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		if err := autostart.SetServiceAutoStart(api.ServiceName, p.Enabled); err != nil {
			return nil, err
		}
		c.logger.Logf("service", "updated Windows service autostart: enabled=%v", p.Enabled)
		return api.SetAutostartParams{Enabled: p.Enabled}, nil
	})

	c.ipcSrv.Handle("doctor.run", func(ctx context.Context, _ []byte) (any, error) {
		c.mu.RLock()
		in := doctor.Inputs{
			Config:      c.cfg,
			ProxyCreds:  c.sec.Proxy,
			ActiveVLESS: c.findActiveVLESSLocked(),
			SingBox:     c.singbox,
			Xray:        c.xray,
			WFP:         c.wfpMgr,
			ClashSecret: c.sec.ClashAPISecret,
		}
		c.mu.RUnlock()
		return doctor.Run(ctx, in), nil
	})

	c.ipcSrv.Handle("connections.list", func(ctx context.Context, _ []byte) (any, error) {
		c.mu.RLock()
		addr := c.cfg.ClashAPIAddr
		secret := c.sec.ClashAPISecret
		c.mu.RUnlock()
		return singbox.NewClashClient(addr, secret).Connections(ctx)
	})

	c.ipcSrv.Handle("logs.tail", func(ctx context.Context, raw []byte) (any, error) {
		var p api.TailLogsParams
		_ = json.Unmarshal(raw, &p)
		if p.Lines <= 0 {
			p.Lines = 100
		}
		fileName := "svc.log"
		switch strings.ToLower(p.Target) {
		case "singbox":
			fileName = "sing-box.log"
		case "xray":
			fileName = "xray.log"
		}
		c.mu.RLock()
		dataDir := c.cfg.DataDir
		c.mu.RUnlock()
		return logging.TailFile(filepath.Join(dataDir, "logs", fileName), p.Lines)
	})
}

func (c *Controller) findActiveVLESSLocked() *subscription.VLESSNode {
	if len(c.sec.VLESSNodes) == 0 {
		return nil
	}
	for i := range c.sec.VLESSNodes {
		if c.sec.VLESSNodes[i].ID == c.cfg.ActiveVLESSNodeID {
			cp := c.sec.VLESSNodes[i]
			return &cp
		}
	}
	return nil
}

func (c *Controller) vlessStatusLocked() api.VLESSStatus {
	st := api.VLESSStatus{
		Enabled:          c.cfg.VLESSEnabled,
		HasSubscription:  c.sec.SubscriptionURL != "",
		SubscriptionName: extractSubscriptionName(c.sec.SubscriptionURL),
		ActiveNodeID:     c.cfg.ActiveVLESSNodeID,
		RoutingMode:      c.cfg.RoutingMode,
		ProxyDetour:      c.cfg.ProxyDetourVLESS,
		Nodes:            make([]api.VLESSNodeInfo, 0, len(c.sec.VLESSNodes)),
	}
	for _, n := range c.sec.VLESSNodes {
		active := n.ID == c.cfg.ActiveVLESSNodeID
		safeName := n.SafeName()
		if active {
			st.ActiveNodeName = safeName
		}
		st.Nodes = append(st.Nodes, api.VLESSNodeInfo{
			ID:        n.ID,
			Name:      safeName,
			Server:    n.Server,
			Port:      n.Port,
			Security:  n.Security,
			Transport: n.Transport,
			Flow:      n.Flow,
			NeedsXray: n.NeedsXray,
			Active:    active,
		})
	}
	return st
}

func (c *Controller) effectiveRDPSettings(cfg api.Config) (bool, []string) {
	allow := c.cliAllowRDP || cfg.TestAllowRDP || len(c.cliRDPCIDRs) > 0
	if !allow {
		return false, nil
	}
	seen := make(map[string]bool)
	var cidrs []string
	add := func(list []string) {
		for _, item := range list {
			item = strings.TrimSpace(item)
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			cidrs = append(cidrs, item)
		}
	}
	add(c.cliRDPCIDRs)
	add(cfg.TestAllowRDPCIDRs)
	add(detectActiveRDPClientCIDRs())
	return true, cidrs
}

func (c *Controller) getConfig() api.Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Controller) getProxyCreds() *api.ProxyCredentials {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.sec.Proxy == nil {
		return nil
	}
	cp := *c.sec.Proxy
	return &cp
}

func parseSetProxyParams(raw []byte) (api.ProxyCredentials, error) {
	var p api.SetProxyParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return api.ProxyCredentials{}, fmt.Errorf("invalid proxy params: %w", err)
	}
	if strings.TrimSpace(p.Raw) != "" {
		return api.ParseProxyString(p.Raw)
	}
	creds := api.ProxyCredentials{
		Host:     strings.TrimSpace(p.Host),
		Port:     p.Port,
		Username: p.Username,
		Password: p.Password,
	}
	if err := creds.Validate(); err != nil {
		return api.ProxyCredentials{}, err
	}
	return creds, nil
}

func resolveFirstIPv4(host string) net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4()
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4
		}
	}
	return nil
}

// resolveHostIPv4Smart resolves host via Cloudflare DoH over the active SOCKS5 proxy first
// (works even when WFP blocks plain UDP:53), falling back to OS DNS.
func resolveHostIPv4Smart(ctx context.Context, creds *api.ProxyCredentials, host string) net.IP {
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4()
	}
	if creds != nil && creds.Host != "" {
		cp := *creds
		tr := &http.Transport{
			DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
				h, portStr, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				port, err := strconv.Atoi(portStr)
				if err != nil {
					return nil, err
				}
				return bridge.DialUpstreamWithRetries(dialCtx, cp, h, port, 1)
			},
			DisableKeepAlives: true,
		}
		client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloudflare-dns.com/dns-query?name="+host+"&type=A", nil)
		if err == nil {
			req.Header.Set("Accept", "application/dns-json")
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				var payload struct {
					Answer []struct {
						Type int    `json:"type"`
						Data string `json:"data"`
					} `json:"Answer"`
				}
				if json.NewDecoder(resp.Body).Decode(&payload) == nil {
					for _, a := range payload.Answer {
						if a.Type == 1 {
							if ip := net.ParseIP(a.Data); ip != nil && ip.To4() != nil {
								return ip.To4()
							}
						}
					}
				}
			}
		}
	}
	return resolveFirstIPv4(host)
}

func extractSubscriptionName(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	if u, err := url.Parse(s); err == nil && strings.TrimSpace(u.Fragment) != "" {
		return subscription.SanitizeNodeName(u.Fragment, "", "Подписка активна")
	}
	if idx := strings.LastIndex(s, "#"); idx != -1 && idx+1 < len(s) {
		return subscription.SanitizeNodeName(s[idx+1:], "", "Подписка активна")
	}
	return "Подписка активна"
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
