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

// RoutingMode determines how non-Antigravity, non-exception traffic is routed.
type RoutingMode string

const (
	RoutingModeAllProxy      RoutingMode = "all_proxy"
	RoutingModeSplitVLESS    RoutingMode = "split_vless"
	RoutingModeDirectDefault RoutingMode = "direct_default"
)

// Config holds non-secret application settings stored in C:\ProgramData\BubbleDouble\config.json.
// Passwords, proxy credentials, and VPN subscription tokens are NEVER stored here.
type Config struct {
	Version               int         `json:"version"`
	Enabled               bool        `json:"enabled"`
	RoutingMode           RoutingMode `json:"routing_mode"`
	ProxyHost             string      `json:"proxy_host"`
	ProxyPort             int         `json:"proxy_port"`
	RelaySocksAddr        string      `json:"relay_socks_addr"`
	RelayHTTPAddr         string      `json:"relay_http_addr"`
	ClashAPIAddr          string      `json:"clash_api_addr"`
	AllowLAN              bool        `json:"allow_lan"`
	BlockQUICOnProxy      bool        `json:"block_quic_on_proxy"`
	DNSUpstream           string      `json:"dns_upstream"`
	WatchdogIntervalSec   int         `json:"watchdog_interval_sec"`
	WatchdogFailThreshold int         `json:"watchdog_fail_threshold"`
	WatchdogProbeTarget   string      `json:"watchdog_probe_target"`
	AntigravityProcesses  []string    `json:"antigravity_processes"`
	AntigravityPathRegex  []string    `json:"antigravity_path_regex"`
	AntigravityLaunchPath string      `json:"antigravity_launch_path"`
	UseDirectExceptions   bool        `json:"use_direct_exceptions"`
	DirectProcesses       []string    `json:"direct_processes"`
	DirectDomains         []string    `json:"direct_domains"`
	LogLevel              string      `json:"log_level"`
	CoreDir               string      `json:"core_dir"`
	DataDir               string      `json:"data_dir"`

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

// DefaultConfig returns a safe, fail-closed MVP configuration.
func DefaultConfig() Config {
	return Config{
		Version:               1,
		Enabled:               true,
		RoutingMode:           RoutingModeAllProxy,
		RelaySocksAddr:        DefaultRelayS5,
		RelayHTTPAddr:         DefaultRelayH,
		ClashAPIAddr:          DefaultClashAPI,
		AllowLAN:              true,
		BlockQUICOnProxy:      true,
		DNSUpstream:           "https://1.1.1.1/dns-query",
		WatchdogIntervalSec:   2,
		WatchdogFailThreshold: 1,
		WatchdogProbeTarget:   "1.1.1.1:443",
		AntigravityProcesses: []string{
			"antigravity.exe",
			"Antigravity.exe",
			"language_server_windows_x64.exe",
			"language_server.exe",
		},
		AntigravityPathRegex: []string{
			`(?i)\\antigravity\\`,
		},
		UseDirectExceptions: false,
		DirectProcesses:     []string{},
		DirectDomains:       []string{},
		LogLevel:            "info",
		CoreDir:             InstallDir + `\core`,
		DataDir:             ProgramDataDir,
		UseVPNExceptions:    false,
		VPNProcesses:        []string{"Telegram.exe", "AyuGram.exe", "Unigram.exe"},
		VPNDomains:          []string{},
		TelegramProcesses:   []string{"Telegram.exe", "AyuGram.exe", "Unigram.exe"},
		VLESSEnabled:        false,
		ProxyDetourVLESS:    false,
	}
}

// EffectiveVPNProcesses returns the configured VPN exception processes, falling back to legacy TelegramProcesses.
func (c Config) EffectiveVPNProcesses() []string {
	if len(c.VPNProcesses) > 0 {
		return c.VPNProcesses
	}
	return c.TelegramProcesses
}

// ProtectedProcessKeywords prevents users from accidentally adding Antigravity or Telegram
// into direct exceptions (bypassing proxy/VPN isolation).
var protectedProcessKeywords = []string{
	"antigravity",
	"language_server",
	"telegram",
	"ayugram",
	"unigram",
}

var forbiddenBroadDomains = map[string]bool{
	"google.com":                       true,
	"googleapis.com":                   true,
	"generativelanguage.googleapis.com": true,
	"antigravity.google":               true,
	"telegram.org":                     true,
	"t.me":                             true,
}

// Validate enforces security invariants before saving or applying config.
func (c *Config) Validate() error {
	if c.WatchdogIntervalSec < 1 || c.WatchdogIntervalSec > 30 {
		return fmt.Errorf("watchdog_interval_sec must be between 1 and 30")
	}
	if c.WatchdogFailThreshold < 1 || c.WatchdogFailThreshold > 5 {
		return fmt.Errorf("watchdog_fail_threshold must be between 1 and 5")
	}
	if err := ValidateDirectExceptions(c.DirectProcesses, c.DirectDomains); err != nil {
		return err
	}
	if err := ValidateVPNExceptions(c.EffectiveVPNProcesses(), c.VPNDomains); err != nil {
		return err
	}
	return nil
}

// ValidateVPNExceptions ensures Antigravity can never be diverted from Residential SOCKS5 into Xray VPN.
func ValidateVPNExceptions(processes, domains []string) error {
	for _, p := range processes {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp == "" {
			continue
		}
		if strings.Contains(lp, "antigravity") || strings.Contains(lp, "language_server") {
			return fmt.Errorf("VPN exception %q is forbidden: Antigravity must always use Residential SOCKS5", p)
		}
	}
	for _, d := range domains {
		ld := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))
		if ld == "antigravity.google" || ld == "generativelanguage.googleapis.com" {
			return fmt.Errorf("VPN domain %q is forbidden: Antigravity traffic must stay on Residential SOCKS5", d)
		}
	}
	return nil
}

// ValidateDirectExceptions ensures Antigravity/Telegram and critical API domains
// can never be added to direct-bypass lists.
func ValidateDirectExceptions(processes, domains []string) error {
	for _, p := range processes {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp == "" {
			continue
		}
		for _, kw := range protectedProcessKeywords {
			if strings.Contains(lp, kw) {
				return fmt.Errorf("direct exception %q is forbidden: matches protected process %q", p, kw)
			}
		}
	}
	for _, d := range domains {
		ld := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(d, "*.")))
		if ld == "" {
			continue
		}
		if forbiddenBroadDomains[ld] {
			return fmt.Errorf("direct domain %q is forbidden to protect Antigravity/Telegram isolation", d)
		}
	}
	return nil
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
	ProxyConfigured bool        `json:"proxy_configured"`
	ProxyHost       string      `json:"proxy_host"`
	ProxyPort       int         `json:"proxy_port"`
	ProxyAlive      bool        `json:"proxy_alive"`
	ProxyLatencyMs  int64       `json:"proxy_latency_ms"`
	ProxyExitIP     string      `json:"proxy_exit_ip,omitempty"`
	SingBoxRunning  bool        `json:"singbox_running"`
	TunPresent      bool        `json:"tun_present"`
	TunLUID         uint64      `json:"tun_luid"`
	WFPActive       bool        `json:"wfp_active"`
	WFPFilterCount  int         `json:"wfp_filter_count"`
	WatchdogKills   int64       `json:"watchdog_kills"`
	LastCheckAt     time.Time   `json:"last_check_at"`
	LastError       string      `json:"last_error,omitempty"`
	RoutingMode         RoutingMode `json:"routing_mode"`
	VLESSEnabled        bool        `json:"vless_enabled"`
	VLESSNodeName       string      `json:"vless_node_name,omitempty"`
	VLESSServer         string      `json:"vless_server,omitempty"`
	ProxyDetourVLESS    bool        `json:"proxy_detour_vless"`
	UseVPNExceptions    bool        `json:"use_vpn_exceptions"`
	VPNExceptionCount   int         `json:"vpn_exception_count"`
	UseDirectExceptions bool        `json:"use_direct_exceptions"`
	DirectExceptionCount int        `json:"direct_exception_count"`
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

// VLESSStatus reports configured VLESS/PaperVPN state without exposing UUIDs or tokens.
type VLESSStatus struct {
	Enabled          bool            `json:"enabled"`
	HasSubscription  bool            `json:"has_subscription"`
	SubscriptionName string          `json:"subscription_name,omitempty"`
	ActiveNodeID     string          `json:"active_node_id,omitempty"`
	ActiveNodeName  string          `json:"active_node_name,omitempty"`
	RoutingMode     RoutingMode     `json:"routing_mode"`
	ProxyDetour     bool            `json:"proxy_detour_vless"`
	Nodes           []VLESSNodeInfo `json:"nodes"`
}

// ImportVLESSParams accepts a PaperVPN/Happ subscription URL or vless:// URI(s).
type ImportVLESSParams struct {
	Raw string `json:"raw"`
}

// SelectVLESSParams selects the active VLESS node and optionally enables VLESS routing.
type SelectVLESSParams struct {
	NodeID string `json:"node_id"`
	Enable bool   `json:"enable"`
}

// SetRoutingModeParams switches between all_proxy and split_vless (and optional proxy detour).
type SetRoutingModeParams struct {
	Mode             RoutingMode `json:"mode"`
	ProxyDetourVLESS *bool       `json:"proxy_detour_vless,omitempty"`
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

// GatekeeperDecision tells the Antigravity launcher whether launching is permitted.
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
	Target string `json:"target"` // "svc" or "singbox"
	Lines  int    `json:"lines"`
}
