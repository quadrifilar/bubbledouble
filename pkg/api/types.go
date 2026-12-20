package api

import (
	"fmt"
	"strings"
	"time"
)

const (
	AppName         = "BubbleDouble"
	ServiceName     = "BubbleDoubleSvc"
	PipeName        = `\\.\pipe\bubbledouble`
	ProgramDataDir  = `C:\ProgramData\BubbleDouble`
	InstallDir      = `C:\Program Files\BubbleDouble`
	TunInterface    = "BubbleDoubleTUN"
	DefaultRelayS5  = "127.0.0.1:1080"
	DefaultRelayH   = "127.0.0.1:3128"
	DefaultClashAPI = "127.0.0.1:9090"
)

// RoutingMode determines how non-protected, non-exception system traffic is routed.
type RoutingMode string

const (
	RoutingModeAllProxy      RoutingMode = "all_proxy"
	RoutingModeSplitVLESS    RoutingMode = "split_vless"
	RoutingModeDirectDefault RoutingMode = "direct_default"
)

// ProtectedApp defines an application profile that is ALWAYS pinned to Residential SOCKS5,
// guarded by dynamic exception validation, Watchdog, and Gatekeeper.
type ProtectedApp struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Enabled          bool     `json:"enabled"`
	Processes        []string `json:"processes"`
	PathRegexes      []string `json:"path_regexes,omitempty"`
	LaunchPath       string   `json:"launch_path,omitempty"`
	ProtectedDomains []string `json:"protected_domains,omitempty"`
	KillOnFailure    bool     `json:"kill_on_failure"`
	Builtin          bool     `json:"builtin,omitempty"`
}

// DefaultProtectedApps returns curated presets with known helper processes and API domains.
func DefaultProtectedApps() []ProtectedApp {
	return []ProtectedApp{
		{
			ID:      "antigravity",
			Name:    "Antigravity",
			Enabled: true,
			Processes: []string{
				"antigravity.exe",
				"Antigravity.exe",
				"language_server_windows_x64.exe",
				"language_server.exe",
			},
			PathRegexes: []string{`(?i)\\antigravity\\`},
			ProtectedDomains: []string{
				"antigravity.google",
				"generativelanguage.googleapis.com",
				"googleapis.com",
			},
			KillOnFailure: true,
			Builtin:       true,
		},
		{
			ID:      "claude",
			Name:    "Claude Desktop / Code",
			Enabled: false,
			Processes: []string{
				"Claude.exe",
				"claude.exe",
				"cowork-svc.exe",
				"chrome-native-host.exe",
				"claude-ssh-broker.exe",
				"claude-ssh-proxy.exe",
			},
			PathRegexes: []string{`(?i)\\claude`, `(?i)\\windowsapps\\claude_`},
			ProtectedDomains: []string{
				"claude.ai",
				"api.anthropic.com",
				"assets-proxy.anthropic.com",
			},
			KillOnFailure: true,
			Builtin:       true,
		},
		{
			ID:      "chatgpt",
			Name:    "ChatGPT / Codex",
			Enabled: false,
			Processes: []string{
				"ChatGPT.exe",
				"chatgpt.exe",
				"Codex.exe",
				"codex.exe",
			},
			PathRegexes: []string{`(?i)\\chatgpt`, `(?i)\\codex`},
			ProtectedDomains: []string{
				"chatgpt.com",
				"api.openai.com",
				"oaistatic.com",
				"oaiusercontent.com",
			},
			KillOnFailure: true,
			Builtin:       true,
		},
		{
			ID:      "cursor",
			Name:    "Cursor IDE",
			Enabled: false,
			Processes: []string{
				"Cursor.exe",
				"cursor.exe",
			},
			PathRegexes: []string{`(?i)\\cursor\\`},
			ProtectedDomains: []string{
				"cursor.com",
				"cursor.sh",
				"api2.cursor.sh",
			},
			KillOnFailure: false,
			Builtin:       true,
		},
	}
}

// Config holds non-secret application settings stored in C:\ProgramData\BubbleDouble\config.json.
// Passwords, proxy credentials, and VPN subscription tokens are NEVER stored here.
type Config struct {
	Version               int            `json:"version"`
	Enabled               bool           `json:"enabled"`
	RoutingMode           RoutingMode    `json:"routing_mode"`
	ProxyHost             string         `json:"proxy_host"`
	ProxyPort             int            `json:"proxy_port"`
	RelaySocksAddr        string         `json:"relay_socks_addr"`
	RelayHTTPAddr         string         `json:"relay_http_addr"`
	ClashAPIAddr          string         `json:"clash_api_addr"`
	AllowLAN              bool           `json:"allow_lan"`
	BlockQUICOnProxy      bool           `json:"block_quic_on_proxy"`
	DNSUpstream           string         `json:"dns_upstream"`
	WatchdogIntervalSec   int            `json:"watchdog_interval_sec"`
	WatchdogFailThreshold int            `json:"watchdog_fail_threshold"`
	WatchdogKillEnabled   bool           `json:"watchdog_kill_enabled"`
	WatchdogProbeTarget   string         `json:"watchdog_probe_target"`
	ProtectedApps         []ProtectedApp `json:"protected_apps"`

	// Legacy fields kept for backward compatibility with older config.json files.
	AntigravityProcesses  []string `json:"antigravity_processes,omitempty"`
	AntigravityPathRegex  []string `json:"antigravity_path_regex,omitempty"`
	AntigravityLaunchPath string   `json:"antigravity_launch_path,omitempty"`

	UseDirectExceptions bool     `json:"use_direct_exceptions"`
	DirectProcesses     []string `json:"direct_processes"`
	DirectDomains       []string `json:"direct_domains"`
	LogLevel            string   `json:"log_level"`
	CoreDir             string   `json:"core_dir"`
	DataDir             string   `json:"data_dir"`

	// Xray VPN (VLESS) exceptions
	UseVPNExceptions  bool     `json:"use_vpn_exceptions"`
	VPNProcesses      []string `json:"vpn_processes,omitempty"`
	VPNDomains        []string `json:"vpn_domains,omitempty"`
	TelegramProcesses []string `json:"telegram_processes,omitempty"` // Legacy alias for VPNProcesses
	VLESSEnabled      bool     `json:"vless_enabled"`
	ActiveVLESSNodeID string   `json:"active_vless_node_id,omitempty"`
	ProxyDetourVLESS  bool     `json:"proxy_detour_vless"`

	// Lab / VPS testing ONLY: keeps RDP (TCP/UDP 3389) and admin IP reachable across TUN + WFP.
	TestAllowRDP      bool     `json:"test_allow_rdp,omitempty"`
	TestAllowRDPCIDRs []string `json:"test_allow_rdp_cidrs,omitempty"`
}

// DefaultConfig returns a safe, fail-closed universal configuration.
func DefaultConfig() Config {
	return Config{
		Version:               2,
		Enabled:               true,
		RoutingMode:           RoutingModeAllProxy,
		RelaySocksAddr:        DefaultRelayS5,
		RelayHTTPAddr:         DefaultRelayH,
		ClashAPIAddr:          DefaultClashAPI,
		AllowLAN:              true,
		BlockQUICOnProxy:      true,
		DNSUpstream:           "https://1.1.1.1/dns-query",
		WatchdogIntervalSec:   2,
		WatchdogFailThreshold: 2,
		WatchdogKillEnabled:   true,
		WatchdogProbeTarget:   "1.1.1.1:443",
		ProtectedApps:         DefaultProtectedApps(),
		UseDirectExceptions:   false,
		DirectProcesses:       []string{},
		DirectDomains:         []string{},
		LogLevel:              "info",
		CoreDir:               InstallDir + `\core`,
		DataDir:               ProgramDataDir,
		UseVPNExceptions:      false,
		VPNProcesses:          []string{"Telegram.exe", "AyuGram.exe", "Unigram.exe"},
		VPNDomains:            []string{},
		VLESSEnabled:          false,
		ProxyDetourVLESS:      false,
	}
}

// EffectiveProtectedApps returns configured protected apps, migrating legacy Antigravity fields if needed.
func (c Config) EffectiveProtectedApps() []ProtectedApp {
	if len(c.ProtectedApps) > 0 {
		return c.ProtectedApps
	}
	apps := DefaultProtectedApps()
	if len(c.AntigravityProcesses) > 0 {
		apps[0].Processes = append([]string(nil), c.AntigravityProcesses...)
	}
	if len(c.AntigravityPathRegex) > 0 {
		apps[0].PathRegexes = append([]string(nil), c.AntigravityPathRegex...)
	}
	if c.AntigravityLaunchPath != "" {
		apps[0].LaunchPath = c.AntigravityLaunchPath
	}
	return apps
}

// ActiveProtectedNames returns display names of all enabled ProtectedApps.
func (c Config) ActiveProtectedNames() []string {
	var out []string
	for _, app := range c.EffectiveProtectedApps() {
		if app.Enabled {
			out = append(out, app.Name)
		}
	}
	return out
}

// ActiveProtectedProcesses returns unique process names across all enabled ProtectedApps.
func (c Config) ActiveProtectedProcesses() []string {
	return collectUnique(c.EffectiveProtectedApps(), func(a ProtectedApp) []string {
		if !a.Enabled {
			return nil
		}
		return a.Processes
	})
}

// ActiveProtectedPathRegexes returns unique path regexes across all enabled ProtectedApps.
func (c Config) ActiveProtectedPathRegexes() []string {
	return collectUnique(c.EffectiveProtectedApps(), func(a ProtectedApp) []string {
		if !a.Enabled {
			return nil
		}
		return a.PathRegexes
	})
}

// ActiveProtectedDomains returns unique protected API domains across all enabled ProtectedApps.
func (c Config) ActiveProtectedDomains() []string {
	return collectUnique(c.EffectiveProtectedApps(), func(a ProtectedApp) []string {
		if !a.Enabled {
			return nil
		}
		return a.ProtectedDomains
	})
}

// ActiveKillableTargets returns process names and path regexes that Watchdog is allowed to terminate on failure.
func (c Config) ActiveKillableTargets() ([]string, []string) {
	if !c.WatchdogKillEnabled {
		return nil, nil
	}
	procs := collectUnique(c.EffectiveProtectedApps(), func(a ProtectedApp) []string {
		if !a.Enabled || !a.KillOnFailure {
			return nil
		}
		return a.Processes
	})
	regexes := collectUnique(c.EffectiveProtectedApps(), func(a ProtectedApp) []string {
		if !a.Enabled || !a.KillOnFailure {
			return nil
		}
		return a.PathRegexes
	})
	return procs, regexes
}

// EffectiveVPNProcesses returns configured VPN exception processes, falling back to legacy TelegramProcesses.
func (c Config) EffectiveVPNProcesses() []string {
	if len(c.VPNProcesses) > 0 {
		return c.VPNProcesses
	}
	return c.TelegramProcesses
}

func collectUnique(apps []ProtectedApp, pick func(ProtectedApp) []string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, app := range apps {
		for _, item := range pick(app) {
			s := strings.TrimSpace(item)
			if s == "" {
				continue
			}
			key := strings.ToLower(s)
			if !seen[key] {
				seen[key] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// Validate enforces dynamic security invariants before saving or applying config.
func (c *Config) Validate() error {
	if c.WatchdogIntervalSec < 1 || c.WatchdogIntervalSec > 30 {
		return fmt.Errorf("watchdog_interval_sec must be between 1 and 30")
	}
	if c.WatchdogFailThreshold < 1 || c.WatchdogFailThreshold > 5 {
		return fmt.Errorf("watchdog_fail_threshold must be between 1 and 5")
	}
	if err := c.ValidateDirectExceptionsForConfig(c.DirectProcesses, c.DirectDomains); err != nil {
		return err
	}
	if err := c.ValidateVPNExceptionsForConfig(c.EffectiveVPNProcesses(), c.VPNDomains); err != nil {
		return err
	}
	return nil
}

// ValidateDirectExceptionsForConfig ensures no active ProtectedApp process/domain (or active VPN process)
// can be bypassed to direct home IP.
func (c *Config) ValidateDirectExceptionsForConfig(processes, domains []string) error {
	protProcs := make(map[string]bool)
	for _, p := range c.ActiveProtectedProcesses() {
		protProcs[strings.ToLower(strings.TrimSpace(p))] = true
	}
	protDoms := make(map[string]bool)
	for _, d := range c.ActiveProtectedDomains() {
		protDoms[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))] = true
	}

	for _, p := range processes {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp == "" {
			continue
		}
		if protProcs[lp] {
			return fmt.Errorf("исключение напрямую %q запрещено: процесс входит в Защищённые приложения", p)
		}
	}
	for _, d := range domains {
		ld := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))
		if ld == "" {
			continue
		}
		if protDoms[ld] {
			return fmt.Errorf("домен напрямую %q запрещён: защищён активным профилем приложения", d)
		}
	}
	return nil
}

// ValidateVPNExceptionsForConfig ensures no active ProtectedApp process/domain is diverted to Xray VPN
// instead of Residential SOCKS5.
func (c *Config) ValidateVPNExceptionsForConfig(processes, domains []string) error {
	protProcs := make(map[string]bool)
	for _, p := range c.ActiveProtectedProcesses() {
		protProcs[strings.ToLower(strings.TrimSpace(p))] = true
	}
	protDoms := make(map[string]bool)
	for _, d := range c.ActiveProtectedDomains() {
		protDoms[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))] = true
	}

	for _, p := range processes {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp == "" {
			continue
		}
		if protProcs[lp] {
			return fmt.Errorf("исключение через VPN %q запрещено: процесс входит в Защищённые приложения (только Резидентские SOCKS5)", p)
		}
	}
	for _, d := range domains {
		ld := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))
		if ld == "" {
			continue
		}
		if protDoms[ld] {
			return fmt.Errorf("домен через VPN %q запрещён: защищён активным профилем приложения", d)
		}
	}
	return nil
}

// ValidateDirectExceptions validates against DefaultConfig (kept for backward compatibility in tests).
func ValidateDirectExceptions(processes, domains []string) error {
	cfg := DefaultConfig()
	return cfg.ValidateDirectExceptionsForConfig(processes, domains)
}

// HealthState represents the overall security state of the isolation chain.
type HealthState string

const (
	StateHealthy   HealthState = "healthy"
	StateDegraded  HealthState = "degraded"
	StateUnhealthy HealthState = "unhealthy"
	StateStopped   HealthState = "stopped"
)

// HealthStatus is returned by the service over IPC to the UI and Gatekeeper.
type HealthStatus struct {
	Enabled              bool        `json:"enabled"`
	State                HealthState `json:"state"`
	ProxyConfigured      bool        `json:"proxy_configured"`
	ProxyHost            string      `json:"proxy_host"`
	ProxyPort            int         `json:"proxy_port"`
	ProxyAlive           bool        `json:"proxy_alive"`
	ProxyLatencyMs       int64       `json:"proxy_latency_ms"`
	ProxyExitIP          string      `json:"proxy_exit_ip,omitempty"`
	SingBoxRunning       bool        `json:"singbox_running"`
	TunPresent           bool        `json:"tun_present"`
	TunLUID              uint64      `json:"tun_luid"`
	WFPActive            bool        `json:"wfp_active"`
	WFPFilterCount       int         `json:"wfp_filter_count"`
	WatchdogKills        int64       `json:"watchdog_kills"`
	WatchdogKillEnabled  bool        `json:"watchdog_kill_enabled"`
	ProtectedAppNames    []string    `json:"protected_app_names"`
	LastCheckAt          time.Time   `json:"last_check_at"`
	LastError            string      `json:"last_error,omitempty"`
	RoutingMode          RoutingMode `json:"routing_mode"`
	VLESSEnabled         bool        `json:"vless_enabled"`
	VLESSNodeName        string      `json:"vless_node_name,omitempty"`
	VLESSServer          string      `json:"vless_server,omitempty"`
	ProxyDetourVLESS     bool        `json:"proxy_detour_vless"`
	UseVPNExceptions     bool        `json:"use_vpn_exceptions"`
	VPNExceptionCount    int         `json:"vpn_exception_count"`
	UseDirectExceptions  bool        `json:"use_direct_exceptions"`
	DirectExceptionCount int         `json:"direct_exception_count"`
}

// VLESSNodeInfo is a secret-free summary of a parsed VLESS node for CLI and UI.
type VLESSNodeInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Server    string `json:"server"`
	Port      int    `json:"port"`
	Security  string `json:"security"`
	Transport string `json:"transport"`
	Flow      string `json:"flow,omitempty"`
	NeedsXray bool   `json:"needs_xray"`
	Active    bool   `json:"active"`
}

// VLESSStatus reports configured Xray VPN state without exposing UUIDs or tokens.
type VLESSStatus struct {
	Enabled          bool            `json:"enabled"`
	HasSubscription  bool            `json:"has_subscription"`
	SubscriptionName string          `json:"subscription_name,omitempty"`
	ActiveNodeID     string          `json:"active_node_id,omitempty"`
	ActiveNodeName   string          `json:"active_node_name,omitempty"`
	RoutingMode      RoutingMode     `json:"routing_mode"`
	ProxyDetour      bool            `json:"proxy_detour_vless"`
	Nodes            []VLESSNodeInfo `json:"nodes"`
}

// ImportVLESSParams accepts an Xray VPN subscription URL or vless:// URI(s).
type ImportVLESSParams struct {
	Raw string `json:"raw"`
}

// SelectVLESSParams selects the active VLESS node and optionally enables Xray VPN routing.
type SelectVLESSParams struct {
	NodeID string `json:"node_id"`
	Enable bool   `json:"enable"`
}

// SetRoutingModeParams switches between all_proxy, split_vless, and direct_default.
type SetRoutingModeParams struct {
	Mode             RoutingMode `json:"mode"`
	ProxyDetourVLESS *bool       `json:"proxy_detour_vless,omitempty"`
}

// SetProtectedAppsParams updates the universal list of Protected Apps and Watchdog settings.
type SetProtectedAppsParams struct {
	Apps                  []ProtectedApp `json:"apps"`
	WatchdogKillEnabled   *bool          `json:"watchdog_kill_enabled,omitempty"`
	WatchdogFailThreshold *int           `json:"watchdog_fail_threshold,omitempty"`
}

// CheckStatus represents the outcome of a single diagnostic check.
type CheckStatus string

const (
	CheckPass CheckStatus = "pass"
	CheckWarn CheckStatus = "warn"
	CheckFail CheckStatus = "fail"
)

// CheckResult is one row of a `doctor` diagnostic report.
type CheckResult struct {
	Name    string      `json:"name"`
	Status  CheckStatus `json:"status"`
	Detail  string      `json:"detail"`
	FixHint string      `json:"fix_hint,omitempty"`
}

// DoctorReport aggregates all diagnostic layer checks.
type DoctorReport struct {
	Timestamp time.Time     `json:"timestamp"`
	Overall   CheckStatus   `json:"overall"`
	Checks    []CheckResult `json:"checks"`
}

// ConnectionInfo represents an active connection observed via sing-box Clash API.
type ConnectionInfo struct {
	ID          string   `json:"id"`
	Process     string   `json:"process"`
	ProcessPath string   `json:"process_path"`
	Network     string   `json:"network"`
	Host        string   `json:"host"`
	DestIP      string   `json:"dest_ip"`
	DestPort    string   `json:"dest_port"`
	Chains      []string `json:"chains"`
	Rule        string   `json:"rule"`
	Upload      int64    `json:"upload"`
	Download    int64    `json:"download"`
}

// ProxyTestResult is returned when validating a proxy before applying it.
type ProxyTestResult struct {
	OK        bool   `json:"ok"`
	ExitIP    string `json:"exit_ip,omitempty"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// GatekeeperDecision tells the launcher whether starting a protected app is permitted.
type GatekeeperDecision struct {
	Allowed bool        `json:"allowed"`
	State   HealthState `json:"state"`
	Reason  string      `json:"reason"`
}

// IPCRequest is a JSON-RPC-like request sent over Named Pipe.
type IPCRequest struct {
	Method string `json:"method"`
	Params []byte `json:"params,omitempty"`
}

// IPCResponse is the corresponding JSON response.
type IPCResponse struct {
	OK    bool   `json:"ok"`
	Data  []byte `json:"data,omitempty"`
	Error string `json:"error,omitempty"`
}

// SetProxyParams is sent to proxy.test / proxy.set.
type SetProxyParams struct {
	Raw      string `json:"raw,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// SetDirectParams updates direct exception lists and activation toggle.
type SetDirectParams struct {
	Enabled         *bool    `json:"enabled,omitempty"`
	DirectProcesses []string `json:"direct_processes"`
	DirectDomains   []string `json:"direct_domains"`
	AllowLAN        *bool    `json:"allow_lan,omitempty"`
}

// SetVPNExceptionsParams updates Xray VPN exception lists and activation toggle.
type SetVPNExceptionsParams struct {
	Enabled      bool     `json:"enabled"`
	VPNProcesses []string `json:"vpn_processes"`
	VPNDomains   []string `json:"vpn_domains"`
}

// TailLogsParams requests the last N lines of a log file.
type TailLogsParams struct {
	Target string `json:"target"` // "svc", "singbox", or "xray"
	Lines  int    `json:"lines"`
}

// AutostartStatus reports Windows autostart state for both the tray UI and the background service.
type AutostartStatus struct {
	UIEnabled      bool   `json:"ui_enabled"`
	ServiceEnabled bool   `json:"service_enabled"`
	ServiceError   string `json:"service_error,omitempty"`
}

// SetAutostartParams toggles Windows autostart.
type SetAutostartParams struct {
	Enabled bool `json:"enabled"`
}
