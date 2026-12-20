package singbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bubbledouble/bubbledouble/internal/subscription"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

func TestBuildConfigRuleOrderAndSafety(t *testing.T) {
	cfg := api.DefaultConfig()
	cfg.ProxyHost = "203.0.113.42"
	cfg.ProxyPort = 1080
	cfg.UseDirectExceptions = true
	cfg.DirectProcesses = []string{"steam.exe"}
	cfg.DirectDomains = []string{"gosuslugi.ru"}

	raw, err := BuildConfig(cfg, "test-secret", nil)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON generated: %v", err)
	}

	route := doc["route"].(map[string]any)
	if route["final"] != "proxy-relay-out" {
		t.Fatalf("expected final=proxy-relay-out, got %v", route["final"])
	}

	rules := route["rules"].([]any)
	agIdx, proxyBypassIdx, directDomainIdx, quicIdx := -1, -1, -1, -1
	for i, r := range rules {
		m := r.(map[string]any)
		if _, ok := m["process_name"]; ok && m["outbound"] == "proxy-relay-out" {
			agIdx = i
		}
		if cidrs, ok := m["ip_cidr"].([]any); ok && len(cidrs) == 1 && cidrs[0] == "203.0.113.42/32" {
			proxyBypassIdx = i
		}
		if _, ok := m["domain_suffix"]; ok && m["outbound"] == "direct" {
			directDomainIdx = i
		}
		if m["network"] == "udp" && m["action"] == "reject" {
			quicIdx = i
		}
	}

	if agIdx == -1 || proxyBypassIdx == -1 || directDomainIdx == -1 || quicIdx == -1 {
		t.Fatalf("missing expected rules: ag=%d proxy=%d direct=%d quic=%d\n%s", agIdx, proxyBypassIdx, directDomainIdx, quicIdx, string(raw))
	}
	if agIdx >= directDomainIdx {
		t.Fatalf("Antigravity rule (%d) MUST precede direct domain exceptions (%d)", agIdx, directDomainIdx)
	}
	if strings.Contains(string(raw), "password") {
		t.Fatal("sing-box runtime config must never contain proxy password")
	}
}

func TestBuildConfigTestAllowRDPExcludeAddress(t *testing.T) {
	cfg := api.DefaultConfig()
	cfg.ProxyHost = "203.0.113.42"
	cfg.ProxyPort = 1080
	cfg.TestAllowRDP = true
	cfg.TestAllowRDPCIDRs = []string{"198.51.100.7"}

	raw, err := BuildConfig(cfg, "secret", nil)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	inbounds := doc["inbounds"].([]any)
	tun := inbounds[0].(map[string]any)
	excl, ok := tun["route_exclude_address"].([]any)
	if !ok || len(excl) != 2 || excl[0] != "203.0.113.42/32" || excl[1] != "198.51.100.7/32" {
		t.Fatalf("expected route_exclude_address=[203.0.113.42/32, 198.51.100.7/32], got %v", tun["route_exclude_address"])
	}
}

func TestBuildConfigVLESSAndTelegramSplitMode(t *testing.T) {
	cfg := api.DefaultConfig()
	cfg.ProxyHost = "203.0.113.42"
	cfg.ProxyPort = 1080
	cfg.VLESSEnabled = true
	cfg.UseVPNExceptions = true
	cfg.RoutingMode = api.RoutingModeSplitVLESS
	cfg.ProxyDetourVLESS = true

	node := &subscription.VLESSNode{
		ID:          "vless-1",
		Name:        "PaperVPN NL",
		Server:      "198.51.100.55",
		Port:        443,
		UUID:        "11111111-2222-3333-4444-555555555555",
		Flow:        "xtls-rprx-vision",
		Security:    "reality",
		SNI:         "www.microsoft.com",
		Fingerprint: "chrome",
		PublicKey:   "PUBKEY",
		ShortID:     "abcd",
		Transport:   "tcp",
	}

	raw, err := BuildConfig(cfg, "secret", node)
	if err != nil {
		t.Fatalf("BuildConfig with VLESS failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	route := doc["route"].(map[string]any)
	if route["final"] != "vless-out" {
		t.Fatalf("expected final=vless-out in split_vless mode, got %v", route["final"])
	}

	rules := route["rules"].([]any)
	tgIdx, agIdx, vlessDirectIdx, proxyDetourIdx := -1, -1, -1, -1
	for i, r := range rules {
		m := r.(map[string]any)
		if _, ok := m["process_name"]; ok && m["outbound"] == "vless-out" {
			tgIdx = i
		}
		if _, ok := m["process_name"]; ok && m["outbound"] == "proxy-relay-out" {
			agIdx = i
		}
		if cidrs, ok := m["ip_cidr"].([]any); ok && len(cidrs) == 1 {
			if cidrs[0] == "198.51.100.55/32" && m["outbound"] == "direct" {
				vlessDirectIdx = i
			}
			if cidrs[0] == "203.0.113.42/32" && m["outbound"] == "vless-out" {
				proxyDetourIdx = i
			}
		}
	}
	if tgIdx == -1 || agIdx == -1 || vlessDirectIdx == -1 || proxyDetourIdx == -1 {
		t.Fatalf("missing expected Phase 2 rules: tg=%d ag=%d vlessDirect=%d proxyDetour=%d\n%s",
			tgIdx, agIdx, vlessDirectIdx, proxyDetourIdx, string(raw))
	}
	if tgIdx >= agIdx {
		t.Fatalf("expected Telegram rule (%d) before Antigravity rule (%d)", tgIdx, agIdx)
	}
}

func TestBuildConfigDirectDefaultAndDisabledExceptions(t *testing.T) {
	cfg := api.DefaultConfig()
	cfg.ProxyHost = "203.0.113.42"
	cfg.ProxyPort = 1080
	cfg.RoutingMode = api.RoutingModeDirectDefault
	cfg.UseDirectExceptions = false
	cfg.DirectDomains = []string{"gosuslugi.ru"}
	cfg.UseVPNExceptions = false
	cfg.VLESSEnabled = true

	raw, err := BuildConfig(cfg, "secret", &subscription.VLESSNode{
		ID: "v1", Server: "198.51.100.55", ResolvedIP: "198.51.100.55", Port: 443,
		UUID: "11111111-2222-3333-4444-555555555555", Security: "tls", Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	route := doc["route"].(map[string]any)
	if route["final"] != "direct" {
		t.Fatalf("expected final=direct in direct_default mode, got %v", route["final"])
	}
	if strings.Contains(string(raw), "gosuslugi.ru") {
		t.Fatal("disabled direct exceptions should not be emitted into sing-box.json")
	}
	if strings.Contains(string(raw), "Telegram.exe") {
		t.Fatal("disabled VPN exceptions should not be emitted into sing-box.json")
	}
}

func TestSingBoxBinarySchemaCheck(t *testing.T) {
	bin := os.Getenv("SINGBOX_CHECK_BIN")
	if bin == "" {
		t.Skip("set SINGBOX_CHECK_BIN to run real sing-box check validation")
	}

	cases := []struct {
		name  string
		cfg   func() api.Config
		vless *subscription.VLESSNode
	}{
		{
			name: "mvp_all_proxy",
			cfg: func() api.Config {
				c := api.DefaultConfig()
				c.DataDir = t.TempDir()
				c.ProxyHost = "203.0.113.42"
				c.ProxyPort = 1080
				c.TestAllowRDP = true
				c.TestAllowRDPCIDRs = []string{"198.51.100.7/32"}
				return c
			},
		},
		{
			name: "phase2_vless_split",
			cfg: func() api.Config {
				c := api.DefaultConfig()
				c.DataDir = t.TempDir()
				c.ProxyHost = "203.0.113.42"
				c.ProxyPort = 1080
				c.VLESSEnabled = true
				c.RoutingMode = api.RoutingModeSplitVLESS
				return c
			},
			vless: &subscription.VLESSNode{
				ID:          "vless-1",
				Name:        "PaperVPN NL",
				Server:      "nl.example.com",
				ResolvedIP:  "198.51.100.55",
				Port:        443,
				UUID:        "11111111-2222-3333-4444-555555555555",
				Flow:        "xtls-rprx-vision",
				Security:    "reality",
				SNI:         "www.microsoft.com",
				Fingerprint: "chrome",
				PublicKey:   "PUBKEY1234567890123456789012345678901234567",
				ShortID:     "abcd",
				Transport:   "tcp",
			},
		},
		{
			name: "phase2_vless_grpc_all_proxy",
			cfg: func() api.Config {
				c := api.DefaultConfig()
				c.DataDir = t.TempDir()
				c.ProxyHost = "203.0.113.42"
				c.ProxyPort = 1080
				c.VLESSEnabled = true
				c.RoutingMode = api.RoutingModeAllProxy
				return c
			},
			vless: &subscription.VLESSNode{
				ID:          "vless-2",
				Name:        "PaperVPN gRPC",
				Server:      "198.51.100.56",
				ResolvedIP:  "198.51.100.56",
				Port:        443,
				UUID:        "11111111-2222-3333-4444-555555555555",
				Security:    "reality",
				SNI:         "www.microsoft.com",
				Fingerprint: "chrome",
				PublicKey:   "PUBKEY1234567890123456789012345678901234567",
				ShortID:     "abcd",
				Transport:   "grpc",
				ServiceName: "grpc-svc",
			},
		},
		{
			name: "phase2_vless_ws_tls",
			cfg: func() api.Config {
				c := api.DefaultConfig()
				c.DataDir = t.TempDir()
				c.ProxyHost = "203.0.113.42"
				c.ProxyPort = 1080
				c.VLESSEnabled = true
				c.RoutingMode = api.RoutingModeAllProxy
				return c
			},
			vless: &subscription.VLESSNode{
				ID:         "vless-3",
				Name:       "PaperVPN WS",
				Server:     "ws.example.com",
				ResolvedIP: "198.51.100.57",
				Port:       443,
				UUID:       "11111111-2222-3333-4444-555555555555",
				Security:   "tls",
				SNI:        "ws.example.com",
				Transport:  "ws",
				Path:       "/ws",
				Host:       "ws.example.com",
			},
		},
		{
			name: "phase2_vless_xray_fallback",
			cfg: func() api.Config {
				c := api.DefaultConfig()
				c.DataDir = t.TempDir()
				c.ProxyHost = "203.0.113.42"
				c.ProxyPort = 1080
				c.VLESSEnabled = true
				c.RoutingMode = api.RoutingModeAllProxy
				return c
			},
			vless: &subscription.VLESSNode{
				ID:         "vless-4",
				Name:       "PaperVPN XHTTP",
				Server:     "198.51.100.58",
				ResolvedIP: "198.51.100.58",
				Port:       443,
				UUID:       "11111111-2222-3333-4444-555555555555",
				Security:   "reality",
				Transport:  "xhttp",
				NeedsXray:  true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := BuildConfig(tc.cfg(), "test-secret", tc.vless)
			if err != nil {
				t.Fatalf("BuildConfig: %v", err)
			}
			p := filepath.Join(t.TempDir(), tc.name+".json")
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(bin, "check", "-c", p).CombinedOutput()
			if err != nil {
				t.Fatalf("sing-box check failed for %s:\n%s\nconfig:\n%s", tc.name, string(out), string(raw))
			}
			t.Logf("sing-box check OK (%s): %s", tc.name, strings.TrimSpace(string(out)))
		})
	}
}
