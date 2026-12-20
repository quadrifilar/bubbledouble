package singbox

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bubbledouble/bubbledouble/internal/secrets"
	"github.com/bubbledouble/bubbledouble/internal/subscription"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

const XrayLocalSocksPort = 10808

// BuildConfig generates a sing-box 1.11+/1.12+ JSON configuration enforcing:
//   - System-wide TUN (Wintun) with auto_route + strict_route
//   - DNS hijack + encrypted DoH through the tunnel (anti-spoofing)
//   - Telegram hard-pinned to vless-out when VLESS is enabled (no fallback)
//   - Antigravity hard-pinned to proxy-relay-out BEFORE any direct exceptions
//   - QUIC (UDP:443) rejected on the SOCKS5 branch to prevent Chromium timeouts
//   - Local Clash API for truthful routing diagnostics
func BuildConfig(cfg api.Config, clashSecret string, activeVLESS *subscription.VLESSNode) ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate config: %w", err)
	}
	relayHost, relayPortStr, err := net.SplitHostPort(cfg.RelaySocksAddr)
	if err != nil {
		return nil, fmt.Errorf("parse relay_socks_addr %q: %w", cfg.RelaySocksAddr, err)
	}
	relayPort, err := strconv.Atoi(relayPortStr)
	if err != nil {
		return nil, fmt.Errorf("parse relay port: %w", err)
	}

	vlessActive := cfg.VLESSEnabled && activeVLESS != nil && activeVLESS.Server != ""

	dnsUpstream := cfg.DNSUpstream
	if dnsUpstream == "" {
		dnsUpstream = "https://1.1.1.1/dns-query"
	}
	logLevel := cfg.LogLevel
	if logLevel == "" {
		logLevel = "info"
	}

	// Bootstrap domains that must resolve via local DNS before tunnel dial.
	var bootstrapDomains []string
	if cfg.ProxyHost != "" && net.ParseIP(cfg.ProxyHost) == nil {
		bootstrapDomains = append(bootstrapDomains, cfg.ProxyHost)
	}
	if vlessActive && net.ParseIP(activeVLESS.EffectiveServer()) == nil {
		bootstrapDomains = append(bootstrapDomains, activeVLESS.EffectiveServer())
	}

	dnsRules := []map[string]any{}
	if len(bootstrapDomains) > 0 {
		dnsRules = append(dnsRules, map[string]any{
			"domain": bootstrapDomains,
			"server": "bootstrap-dns",
		})
	}

	dnsDetour := "proxy-relay-out"
	if vlessActive && cfg.RoutingMode == api.RoutingModeSplitVLESS {
		dnsDetour = "vless-out"
	}

	remoteDNS := buildTypedDNSServer("remote-dns", dnsUpstream, dnsDetour, "bootstrap-dns")
	dnsServers := []map[string]any{
		remoteDNS,
		{
			"type": "local",
			"tag":  "bootstrap-dns",
		},
	}

	// Build outbounds.
	outbounds := []map[string]any{
		{
			"type":        "socks",
			"tag":         "proxy-relay-out",
			"server":      relayHost,
			"server_port": relayPort,
			"version":     "5",
		},
		{
			"type": "direct",
			"tag":  "direct",
		},
	}
	if vlessActive {
		outbounds = append(outbounds, buildVLESSOutbound(*activeVLESS))
	}

	// Route rules — ORDER IS CRITICAL (VPN exceptions -> Protected Apps -> upstream bypass -> Direct exceptions -> final).
	routeRules := []map[string]any{
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
	}

	// 1. VPN exceptions (processes & domains) -> hard-pinned to vless-out when Xray VPN & checkbox enabled.
	if vlessActive && cfg.UseVPNExceptions {
		cleanVPNProcs := cleanStrings(cfg.EffectiveVPNProcesses())
		if len(cleanVPNProcs) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_name": cleanVPNProcs,
				"action":       "route",
				"outbound":     "vless-out",
			})
		}
		cleanVPNDomains := cleanStrings(cfg.VPNDomains)
		if len(cleanVPNDomains) > 0 {
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": cleanVPNDomains,
				"action":        "route",
				"outbound":      "vless-out",
			})
		}
	}

	// 2. Active Protected Apps -> hard-pinned to proxy-relay-out BEFORE any direct rules.
	protProcs := cleanStrings(cfg.ActiveProtectedProcesses())
	if len(protProcs) > 0 {
		routeRules = append(routeRules, map[string]any{
			"process_name": protProcs,
			"action":       "route",
			"outbound":     "proxy-relay-out",
		})
	}
	protRegexes := cleanStrings(cfg.ActiveProtectedPathRegexes())
	if len(protRegexes) > 0 {
		routeRules = append(routeRules, map[string]any{
			"process_path_regex": protRegexes,
			"action":             "route",
			"outbound":           "proxy-relay-out",
		})
	}

	// 3. Upstream VLESS server -> direct (prevents routing loop through TUN).
	if vlessActive {
		routeRules = append(routeRules, hostRouteRule(activeVLESS.EffectiveServer(), "direct"))
	}

	// 4. Upstream SOCKS5 proxy address -> direct (or vless-out when ProxyDetourVLESS is enabled).
	if cfg.ProxyHost != "" {
		proxyTargetOutbound := "direct"
		if vlessActive && cfg.ProxyDetourVLESS {
			proxyTargetOutbound = "vless-out"
		}
		routeRules = append(routeRules, hostRouteRule(cfg.ProxyHost, proxyTargetOutbound))
	}

	// 5. Optional LAN / private networks -> direct.
	if cfg.AllowLAN {
		routeRules = append(routeRules, map[string]any{
			"ip_is_private": true,
			"action":        "route",
			"outbound":      "direct",
		})
	}

	// 5b. Optional lab/VPS RDP management CIDRs -> direct (keeps RDP alive across TUN).
	rdpExclude := normalizeCIDRs(cfg.TestAllowRDPCIDRs)
	if cfg.TestAllowRDP && len(rdpExclude) > 0 {
		routeRules = append(routeRules, map[string]any{
			"ip_cidr":  rdpExclude,
			"action":   "route",
			"outbound": "direct",
		})
	}

	// 6. User direct exceptions (only active when UseDirectExceptions checkbox is enabled).
	if cfg.UseDirectExceptions {
		cleanDirectProcs := cleanStrings(cfg.DirectProcesses)
		if len(cleanDirectProcs) > 0 {
			routeRules = append(routeRules, map[string]any{
				"process_name": cleanDirectProcs,
				"action":       "route",
				"outbound":     "direct",
			})
		}
		cleanDirectDomains := cleanStrings(cfg.DirectDomains)
		if len(cleanDirectDomains) > 0 {
			routeRules = append(routeRules, map[string]any{
				"domain_suffix": cleanDirectDomains,
				"action":        "route",
				"outbound":      "direct",
			})
		}
	}

	// 7. Determine final outbound for all remaining system traffic.
	finalOutbound := "proxy-relay-out"
	switch cfg.RoutingMode {
	case api.RoutingModeSplitVLESS:
		if vlessActive {
			finalOutbound = "vless-out"
		}
	case api.RoutingModeDirectDefault:
		finalOutbound = "direct"
	}
	if cfg.BlockQUICOnProxy && finalOutbound == "proxy-relay-out" {
		routeRules = append(routeRules, map[string]any{
			"network": "udp",
			"port":    443,
			"action":  "reject",
		})
	}

	logOutput := filepath.Join(cfg.DataDir, "logs", "sing-box.log")

	tunInbound := map[string]any{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": api.TunInterface,
		"address":        []string{"172.19.0.1/30"},
		"mtu":            1500,
		"auto_route":     true,
		"strict_route":   true,
		"stack":          "system",
	}

	// Exclude direct upstream proxy/VLESS IPs and optional RDP test CIDRs at the OS route table level
	// so bubbled-svc.exe reaches the purchased SOCKS5 straight out the physical NIC without looping into TUN.
	var routeExcludes []string
	if cfg.ProxyHost != "" && !(vlessActive && cfg.ProxyDetourVLESS) {
		if ip := net.ParseIP(cfg.ProxyHost); ip != nil && ip.To4() != nil {
			routeExcludes = append(routeExcludes, ip.String()+"/32")
		}
	}
	if vlessActive {
		if ip := net.ParseIP(activeVLESS.EffectiveServer()); ip != nil && ip.To4() != nil {
			routeExcludes = append(routeExcludes, ip.String()+"/32")
		}
	}
	if cfg.TestAllowRDP && len(rdpExclude) > 0 {
		routeExcludes = append(routeExcludes, rdpExclude...)
	}
	if excl := normalizeCIDRs(routeExcludes); len(excl) > 0 {
		tunInbound["route_exclude_address"] = excl
	}

	doc := map[string]any{
		"log": map[string]any{
			"level":     logLevel,
			"output":    logOutput,
			"timestamp": true,
		},
		"dns": map[string]any{
			"servers":  dnsServers,
			"rules":    dnsRules,
			"final":    "remote-dns",
			"strategy": "ipv4_only",
		},
		"inbounds":  []map[string]any{tunInbound},
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface":   true,
			"default_domain_resolver": "bootstrap-dns",
			"final":                   finalOutbound,
			"rules":                   routeRules,
		},
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": cfg.ClashAPIAddr,
				"secret":              clashSecret,
			},
		},
	}

	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sing-box config: %w", err)
	}
	return append(out, '\n'), nil
}

func buildTypedDNSServer(tag, rawUpstream, detour, resolverTag string) map[string]any {
	u, err := url.Parse(rawUpstream)
	if err == nil && strings.EqualFold(u.Scheme, "https") && u.Hostname() != "" {
		port := 443
		if p := u.Port(); p != "" {
			if parsed, perr := strconv.Atoi(p); perr == nil && parsed > 0 {
				port = parsed
			}
		}
		path := u.Path
		if path == "" {
			path = "/dns-query"
		}
		srv := map[string]any{
			"type":        "https",
			"tag":         tag,
			"server":      u.Hostname(),
			"server_port": port,
			"path":        path,
			"detour":      detour,
		}
		if net.ParseIP(u.Hostname()) == nil && resolverTag != "" {
			srv["domain_resolver"] = resolverTag
		}
		return srv
	}
	// Fallback: DoH to Cloudflare 1.1.1.1 (no domain bootstrap needed).
	return map[string]any{
		"type":        "https",
		"tag":         tag,
		"server":      "1.1.1.1",
		"server_port": 443,
		"path":        "/dns-query",
		"detour":      detour,
	}
}

func hostRouteRule(host, outbound string) map[string]any {
	if ip := net.ParseIP(host); ip != nil {
		suffix := "/32"
		if ip.To4() == nil {
			suffix = "/128"
		}
		return map[string]any{
			"ip_cidr":  []string{ip.String() + suffix},
			"action":   "route",
			"outbound": outbound,
		}
	}
	return map[string]any{
		"domain":   []string{host},
		"action":   "route",
		"outbound": outbound,
	}
}

func buildVLESSOutbound(n subscription.VLESSNode) map[string]any {
	// Variant B: delegate unsupported transports (e.g. xhttp) to local xray.exe SOCKS5 inbound.
	if n.NeedsXray {
		return map[string]any{
			"type":        "socks",
			"tag":         "vless-out",
			"server":      "127.0.0.1",
			"server_port": XrayLocalSocksPort,
			"version":     "5",
		}
	}

	// Variant A: native sing-box VLESS outbound.
	ob := map[string]any{
		"type":            "vless",
		"tag":             "vless-out",
		"server":          n.EffectiveServer(),
		"server_port":     n.Port,
		"uuid":            n.UUID,
		"packet_encoding": "xudp",
	}
	if n.Flow != "" {
		ob["flow"] = n.Flow
	}

	if n.Security == "tls" || n.Security == "reality" {
		tlsCfg := map[string]any{
			"enabled":     true,
			"server_name": n.EffectiveSNI(),
		}
		if len(n.ALPN) > 0 {
			tlsCfg["alpn"] = n.ALPN
		}
		fp := n.Fingerprint
		if fp == "" && n.Security == "reality" {
			fp = "chrome"
		}
		if fp != "" {
			tlsCfg["utls"] = map[string]any{
				"enabled":     true,
				"fingerprint": fp,
			}
		}
		if n.Security == "reality" {
			tlsCfg["reality"] = map[string]any{
				"enabled":    true,
				"public_key": n.PublicKey,
				"short_id":   n.ShortID,
			}
		}
		ob["tls"] = tlsCfg
	}

	switch n.Transport {
	case "ws":
		tr := map[string]any{"type": "ws", "path": n.Path}
		if n.Host != "" {
			tr["headers"] = map[string]string{"Host": n.Host}
		}
		ob["transport"] = tr
	case "grpc":
		ob["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": n.ServiceName,
		}
	case "httpupgrade":
		tr := map[string]any{"type": "httpupgrade", "path": n.Path}
		if n.Host != "" {
			tr["host"] = n.Host
		}
		ob["transport"] = tr
	}

	return ob
}

// WriteRuntimeConfig atomically writes C:\ProgramData\BubbleDouble\runtime\sing-box.json
// with a protected SYSTEM + Administrators-only DACL (so VLESS UUID & Clash secret are never world-readable).
func WriteRuntimeConfig(cfg api.Config, clashSecret string, activeVLESS *subscription.VLESSNode) (string, error) {
	data, err := BuildConfig(cfg, clashSecret, activeVLESS)
	if err != nil {
		return "", err
	}
	runtimeDir := filepath.Join(cfg.DataDir, "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		return "", fmt.Errorf("create runtime dir: %w", err)
	}
	if err := secrets.RestrictDirACL(runtimeDir); err != nil {
		return "", fmt.Errorf("set runtime dir ACL: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "logs"), 0o755); err != nil {
		return "", fmt.Errorf("create logs dir: %w", err)
	}
	target := filepath.Join(runtimeDir, "sing-box.json")
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", fmt.Errorf("write temp sing-box config: %w", err)
	}
	if err := secrets.RestrictFileACL(tmp); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("set sing-box config ACL: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("commit sing-box config: %w", err)
	}
	_ = secrets.RestrictFileACL(target)
	return target, nil
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(strings.TrimPrefix(s, "*."))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func normalizeCIDRs(in []string) []string {
	seen := make(map[string]bool)
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, ipNet, err := net.ParseCIDR(s); err == nil {
			n := ipNet.String()
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			suffix := "/32"
			if ip.To4() == nil {
				suffix = "/128"
			}
			n := ip.String() + suffix
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}
