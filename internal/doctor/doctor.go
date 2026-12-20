package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bubbledouble/bubbledouble/internal/bridge"
	"github.com/bubbledouble/bubbledouble/internal/singbox"
	"github.com/bubbledouble/bubbledouble/internal/subscription"
	"github.com/bubbledouble/bubbledouble/internal/wfp"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

// Inputs supplies live handles for running a comprehensive multi-layer diagnostic report.
type Inputs struct {
	Config      api.Config
	ProxyCreds  *api.ProxyCredentials
	ActiveVLESS *subscription.VLESSNode
	SingBox     *singbox.Runner
	Xray        *singbox.Runner
	WFP         *wfp.Manager
	ClashSecret string
}

// Run executes layered diagnostics inspired by bubble.zip (06-kak-proverit.md, 04-dns-podmena.md, 08-windows.md).
func Run(ctx context.Context, in Inputs) api.DoctorReport {
	report := api.DoctorReport{
		Timestamp: time.Now(),
		Overall:   api.CheckPass,
	}
	add := func(r api.CheckResult) {
		report.Checks = append(report.Checks, r)
		if r.Status == api.CheckFail {
			report.Overall = api.CheckFail
		} else if r.Status == api.CheckWarn && report.Overall != api.CheckFail {
			report.Overall = api.CheckWarn
		}
	}

	// 1. Upstream SOCKS5 handshake + exit IP.
	if in.ProxyCreds == nil || in.ProxyCreds.Host == "" {
		add(api.CheckResult{
			Name:    "SOCKS5 Proxy",
			Status:  api.CheckFail,
			Detail:  "Proxy credentials are not configured",
			FixHint: "Set proxy via UI or `bubbled-ctl set-proxy user:pass@ip:port`",
		})
	} else {
		pCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		exitIP, lat, err := bridge.ProbeExitIP(pCtx, *in.ProxyCreds)
		cancel()
		if err != nil {
			add(api.CheckResult{
				Name:    "SOCKS5 Proxy",
				Status:  api.CheckFail,
				Detail:  fmt.Sprintf("Handshake/exit IP probe failed (%s): %v", in.ProxyCreds.Redacted(), err),
				FixHint: "Verify proxy address, port, username/password, and provider availability",
			})
		} else {
			add(api.CheckResult{
				Name:   "SOCKS5 Proxy",
				Status: api.CheckPass,
				Detail: fmt.Sprintf("Alive (%dms), egress IP = %s", lat.Milliseconds(), exitIP),
			})
		}
	}

	// 2. Local relay listener check.
	if conn, err := net.DialTimeout("tcp", in.Config.RelaySocksAddr, 2*time.Second); err != nil {
		add(api.CheckResult{
			Name:    "Local SOCKS5 Relay",
			Status:  api.CheckFail,
			Detail:  fmt.Sprintf("Not listening on %s: %v", in.Config.RelaySocksAddr, err),
			FixHint: "Ensure BubbleDoubleSvc service is running",
		})
	} else {
		_ = conn.Close()
		add(api.CheckResult{
			Name:   "Local SOCKS5 Relay",
			Status: api.CheckPass,
			Detail: fmt.Sprintf("Listening on %s (loopback)", in.Config.RelaySocksAddr),
		})
	}

	// 3. sing-box & Wintun adapter.
	sbRunning := in.SingBox != nil && in.SingBox.Running()
	luid, luidErr := singbox.LookupInterfaceLUID(api.TunInterface)
	if sbRunning && luidErr == nil && luid != 0 {
		add(api.CheckResult{
			Name:   "sing-box & Wintun TUN",
			Status: api.CheckPass,
			Detail: fmt.Sprintf("sing-box running, adapter %q active (LUID=0x%x)", api.TunInterface, luid),
		})
	} else {
		add(api.CheckResult{
			Name:    "sing-box & Wintun TUN",
			Status:  api.CheckFail,
			Detail:  fmt.Sprintf("sing-box running=%v, TUN LUID err=%v", sbRunning, luidErr),
			FixHint: "Check C:\\ProgramData\\BubbleDouble\\logs\\sing-box.log and verify wintun.dll is in core\\",
		})
	}

	// 4. WFP Kill-Switch status.
	if in.WFP != nil {
		ws, err := in.WFP.Status()
		if err != nil {
			add(api.CheckResult{
				Name:    "WFP Kill-Switch",
				Status:  api.CheckFail,
				Detail:  fmt.Sprintf("Failed to query WFP sublayer: %v", err),
				FixHint: "Ensure service runs as LocalSystem",
			})
		} else if !ws.Active || ws.FilterCount == 0 {
			add(api.CheckResult{
				Name:    "WFP Kill-Switch",
				Status:  api.CheckFail,
				Detail:  fmt.Sprintf("Sublayer active=%v, filters=%d", ws.Active, ws.FilterCount),
				FixHint: "Enable isolation or restart BubbleDoubleSvc",
			})
		} else {
			add(api.CheckResult{
				Name:   "WFP Kill-Switch",
				Status: api.CheckPass,
				Detail: fmt.Sprintf("Sublayer active (%d persistent/boot-time filters)", ws.FilterCount),
			})
		}
	}

	// 5. Conflicting TUN adapters (Happ, Tailscale, WireGuard, Clash, etc.).
	conflicts := detectConflictingAdapters()
	if len(conflicts) > 0 {
		add(api.CheckResult{
			Name:    "Conflicting TUN Clients",
			Status:  api.CheckWarn,
			Detail:  fmt.Sprintf("Detected active VPN/TUN adapter(s): %s", strings.Join(conflicts, ", ")),
			FixHint: "Disable Happ/Tailscale/other TUN clients to avoid route table conflicts",
		})
	} else {
		add(api.CheckResult{
			Name:   "Conflicting TUN Clients",
			Status: api.CheckPass,
			Detail: "No conflicting VPN/TUN adapters detected",
		})
	}

	// 6. DNS spoofing check (OS resolver vs Cloudflare DoH through proxy/system).
	add(checkDNSSpoofing(ctx, in.ProxyCreds))

	// 7. Truthful routing verification via Clash API (lesson from 03b-gabli-windows.md #12).
	if in.Config.ClashAPIAddr != "" {
		clash := singbox.NewClashClient(in.Config.ClashAPIAddr, in.ClashSecret)
		conns, err := clash.Connections(ctx)
		if err != nil {
			add(api.CheckResult{
				Name:    "Clash API Routing Audit",
				Status:  api.CheckWarn,
				Detail:  fmt.Sprintf("Unable to query Clash API on %s: %v", in.Config.ClashAPIAddr, err),
				FixHint: "Wait for sing-box startup or inspect sing-box.log",
			})
		} else {
			protSet := make(map[string]bool)
			for _, p := range in.Config.ActiveProtectedProcesses() {
				protSet[strings.ToLower(strings.TrimSpace(p))] = true
			}
			vpnSet := make(map[string]bool)
			if in.Config.VLESSEnabled && in.Config.UseVPNExceptions && in.ActiveVLESS != nil {
				for _, p := range in.Config.EffectiveVPNProcesses() {
					vpnSet[strings.ToLower(strings.TrimSpace(p))] = true
				}
			}

			leakedProtected := 0
			leakedVPN := 0
			for _, c := range conns {
				lp := strings.ToLower(strings.TrimSpace(c.Process))
				if protSet[lp] {
					if slices.Contains(c.Chains, "direct") || slices.Contains(c.Chains, "vless-out") {
						leakedProtected++
					}
				}
				if vpnSet[lp] {
					if !slices.Contains(c.Chains, "vless-out") {
						leakedVPN++
					}
				}
			}
			if leakedProtected > 0 || leakedVPN > 0 {
				add(api.CheckResult{
					Name:    "Clash API Routing Audit",
					Status:  api.CheckFail,
					Detail:  fmt.Sprintf("ALERT: Protected app leaks=%d, VPN-exception leaks=%d", leakedProtected, leakedVPN),
					FixHint: "Inspect sing-box.json rule ordering immediately",
				})
			} else {
				add(api.CheckResult{
					Name:   "Clash API Routing Audit",
					Status: api.CheckPass,
					Detail: fmt.Sprintf("Inspected %d active connection(s); 0 leaks for protected/VPN apps", len(conns)),
				})
			}
		}
	}

	// 8. Phase 2 Xray VPN (VLESS) endpoint check (when enabled).
	if in.Config.VLESSEnabled && in.ActiveVLESS != nil {
		targetHost := in.ActiveVLESS.EffectiveServer()
		addr := net.JoinHostPort(targetHost, fmt.Sprintf("%d", in.ActiveVLESS.Port))
		dCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := bridge.DialTCPDirect(dCtx, addr, 4*time.Second, true)
		cancel()
		if err != nil {
			add(api.CheckResult{
				Name:    "Xray VPN (VLESS) Endpoint",
				Status:  api.CheckFail,
				Detail:  fmt.Sprintf("Cannot reach %s (%s): %v", in.ActiveVLESS.SafeName(), addr, err),
				FixHint: "Refresh Xray VPN subscription or select another node",
			})
		} else {
			_ = conn.Close()
			engine := "sing-box native"
			if in.ActiveVLESS.NeedsXray {
				engine = fmt.Sprintf("xray.exe (running=%v)", in.Xray != nil && in.Xray.Running())
			}
			add(api.CheckResult{
				Name:   "Xray VPN (VLESS) Endpoint",
				Status: api.CheckPass,
				Detail: fmt.Sprintf("Reachable: %s (%s, %s, engine=%s)", in.ActiveVLESS.SafeName(), addr, in.ActiveVLESS.Transport, engine),
			})
		}
	}

	return report
}

func checkDNSSpoofing(ctx context.Context, creds *api.ProxyCredentials) api.CheckResult {
	const testHost = "api.anthropic.com"
	osCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	osIPs, osErr := net.DefaultResolver.LookupHost(osCtx, testHost)
	if osErr != nil {
		return api.CheckResult{
			Name:    "DNS Integrity (OS vs DoH)",
			Status:  api.CheckWarn,
			Detail:  fmt.Sprintf("OS DNS lookup for %s failed: %v", testHost, osErr),
			FixHint: "Verify sing-box hijack-dns is active",
		}
	}

	dohIPs, dohErr := queryDoH(ctx, creds, testHost)
	if dohErr != nil {
		return api.CheckResult{
			Name:    "DNS Integrity (OS vs DoH)",
			Status:  api.CheckWarn,
			Detail:  fmt.Sprintf("OS returned %v, but DoH check failed: %v", osIPs, dohErr),
			FixHint: "Check proxy connectivity for DoH verification",
		}
	}

	overlap := false
	for _, a := range osIPs {
		if slices.Contains(dohIPs, a) {
			overlap = true
			break
		}
	}
	if !overlap {
		return api.CheckResult{
			Name:    "DNS Integrity (OS vs DoH)",
			Status:  api.CheckFail,
			Detail:  fmt.Sprintf("Possible DNS spoofing for %s: OS=%v vs DoH=%v", testHost, osIPs, dohIPs),
			FixHint: "Ensure plain DNS (port 53) is blocked by WFP and sing-box hijack-dns is running",
		}
	}
	return api.CheckResult{
		Name:   "DNS Integrity (OS vs DoH)",
		Status: api.CheckPass,
		Detail: fmt.Sprintf("OS DNS matches DoH for %s (%v)", testHost, osIPs),
	}
}

func queryDoH(ctx context.Context, creds *api.ProxyCredentials, host string) ([]string, error) {
	transport := &http.Transport{DisableKeepAlives: true}
	if creds != nil && creds.Host != "" {
		transport.DialContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			h, pStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port := 443
			_, _ = fmt.Sscanf(pStr, "%d", &port)
			return bridge.DialUpstreamWithRetries(dialCtx, *creds, h, port, 1)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloudflare-dns.com/dns-query?name="+host+"&type=A", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var payload struct {
		Answer []struct {
			Type int    `json:"type"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	var ips []string
	for _, a := range payload.Answer {
		if a.Type == 1 && net.ParseIP(a.Data) != nil {
			ips = append(ips, a.Data)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no A records in DoH response")
	}
	return ips, nil
}
