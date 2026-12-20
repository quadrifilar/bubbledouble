package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bubbledouble/bubbledouble/internal/ipc"
	"github.com/bubbledouble/bubbledouble/internal/wfp"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	cmd := strings.ToLower(os.Args[1])
	args := os.Args[2:]
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	client := ipc.NewClient("")

	switch cmd {
	case "status":
		var st api.HealthStatus
		must(client.Call(ctx, "status.get", nil, &st))
		printJSON(st)

	case "test-proxy":
		val := readArgOrFile(args, "usage: bubbled-ctl test-proxy 'user:pass@host:port' | --file <path>")
		var res api.ProxyTestResult
		must(client.Call(ctx, "proxy.test", api.SetProxyParams{Raw: val}, &res))
		printJSON(res)
		if !res.OK {
			os.Exit(1)
		}

	case "set-proxy":
		val := readArgOrFile(args, "usage: bubbled-ctl set-proxy 'user:pass@host:port' | --file <path>")
		var res api.ProxyTestResult
		must(client.Call(ctx, "proxy.set", api.SetProxyParams{Raw: val}, &res))
		fmt.Printf("[OK] Proxy verified & applied atomically: exit IP = %s (%dms)\n", res.ExitIP, res.LatencyMs)

	case "vless-status":
		var st api.VLESSStatus
		must(client.Call(ctx, "vless.status", nil, &st))
		printJSON(st)

	case "import-vless":
		val := readArgOrFile(args, "usage: bubbled-ctl import-vless '<sub-url-or-vless-uri>' | --file <path>")
		var st api.VLESSStatus
		must(client.Call(ctx, "vless.import", api.ImportVLESSParams{Raw: val}, &st))
		fmt.Printf("[OK] Imported %d VLESS node(s):\n", len(st.Nodes))
		for _, n := range st.Nodes {
			engine := "sing-box"
			if n.NeedsXray {
				engine = "xray.exe"
			}
			fmt.Printf("  - %-10s %-26s %s:%d [%s/%s -> %s]\n", n.ID, n.Name, n.Server, n.Port, n.Security, n.Transport, engine)
		}

	case "select-vless":
		if len(args) < 1 {
			fatalf("usage: bubbled-ctl select-vless <node-id>")
		}
		var st api.VLESSStatus
		must(client.Call(ctx, "vless.select", api.SelectVLESSParams{NodeID: args[0], Enable: true}, &st))
		fmt.Printf("[OK] VLESS enabled for Telegram: %s (%s)\n", st.ActiveNodeName, st.ActiveNodeID)

	case "disable-vless":
		var st api.VLESSStatus
		must(client.Call(ctx, "vless.disable", nil, &st))
		fmt.Println("[OK] VLESS disabled; routing returned to all_proxy.")

	case "set-mode":
		if len(args) < 1 {
			fatalf("usage: bubbled-ctl set-mode <all_proxy|split_vless|direct_default>")
		}
		var st api.VLESSStatus
		must(client.Call(ctx, "routing.set_mode", api.SetRoutingModeParams{Mode: api.RoutingMode(args[0])}, &st))
		fmt.Printf("[OK] Routing mode updated to %s\n", st.RoutingMode)

	case "doctor":
		var rep api.DoctorReport
		must(client.Call(ctx, "doctor.run", nil, &rep))
		fmt.Printf("BubbleDouble Doctor (%s) — Overall: %s\n\n", rep.Timestamp.Format(time.RFC3339), strings.ToUpper(string(rep.Overall)))
		for _, ch := range rep.Checks {
			fmt.Printf("  [%s] %s: %s\n", strings.ToUpper(string(ch.Status)), ch.Name, ch.Detail)
			if ch.FixHint != "" {
				fmt.Printf("         Hint: %s\n", ch.FixHint)
			}
		}
		if rep.Overall == api.CheckFail {
			os.Exit(1)
		}

	case "connections":
		var conns []api.ConnectionInfo
		must(client.Call(ctx, "connections.list", nil, &conns))
		for _, c := range conns {
			host := c.Host
			if host == "" {
				host = c.DestIP
			}
			fmt.Printf("%-24s %-5s %-34s -> %v (%s)\n", c.Process, c.Network, host+":"+c.DestPort, c.Chains, c.Rule)
		}

	case "logs":
		target := "svc"
		if len(args) > 0 {
			target = args[0]
		}
		var lines []string
		must(client.Call(ctx, "logs.tail", api.TailLogsParams{Target: target, Lines: 80}, &lines))
		for _, l := range lines {
			fmt.Println(l)
		}

	case "enable":
		var st api.HealthStatus
		must(client.Call(ctx, "service.enable", nil, &st))
		fmt.Printf("Isolation enabled. State: %s\n", st.State)

	case "disable":
		var st api.HealthStatus
		must(client.Call(ctx, "service.disable", nil, &st))
		fmt.Printf("Isolation disabled and WFP filters removed. State: %s\n", st.State)

	case "launch", "launch-antigravity":
		var dec api.GatekeeperDecision
		if err := client.Call(ctx, "gatekeeper.check", nil, &dec); err != nil {
			fatalf("GATEKEEPER BLOCKED: BubbleDouble service unreachable (%v). Application will NOT start.", err)
		}
		if !dec.Allowed {
			fatalf("GATEKEEPER BLOCKED: isolation chain is %s (%s). Application will NOT start.", dec.State, dec.Reason)
		}
		var cfg api.Config
		_ = client.Call(ctx, "config.get", nil, &cfg)

		target := ""
		passArgs := args
		if cmd == "launch-antigravity" {
			target = "antigravity"
		} else if len(args) > 0 {
			target = args[0]
			passArgs = args[1:]
		} else {
			fatalf("usage: bubbled-ctl launch <app-id|path\\to\\app.exe> [args...]")
		}

		exe := resolveLaunchTarget(cfg, target)
		if exe == "" {
			fatalf("GATEKEEPER OK (%s), but executable for %q was not found. Pass full path or set launch_path in Protected Apps.", dec.Reason, target)
		}
		c := exec.Command(exe, passArgs...)
		if err := c.Start(); err != nil {
			fatalf("failed to start %s: %v", exe, err)
		}
		fmt.Printf("[GATEKEEPER OK] Launched %s (pid=%d) — %s\n", exe, c.Process.Pid, dec.Reason)

	case "emergency-reset":
		// Works even when BubbleDoubleSvc is completely dead/crashed. Must run as Administrator.
		_ = client.Call(ctx, "service.disable", nil, nil)
		if err := wfp.NewManager().RemoveAll(); err != nil {
			fatalf("emergency-reset failed to remove WFP sublayer (run as Administrator!): %v", err)
		}
		fmt.Println("[OK] Emergency reset complete: BubbleDouble WFP sublayer & boot-time filters removed.")
		fmt.Println("Next: verify `curl https://api.ipify.org` returns your home IP.")

	default:
		usage()
		os.Exit(2)
	}
}

func readArgOrFile(args []string, usageMsg string) string {
	if len(args) == 0 {
		fatalf("%s", usageMsg)
	}
	if args[0] == "--file" || args[0] == "-f" {
		if len(args) < 2 {
			fatalf("%s", usageMsg)
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			fatalf("read %s: %v", args[1], err)
		}
		text := strings.TrimPrefix(string(raw), "\uFEFF")
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			if s := strings.TrimSpace(line); s != "" && !strings.HasPrefix(s, "#") {
				return s
			}
		}
		fatalf("file %s contains no non-empty value", args[1])
	}
	return args[0]
}

func resolveLaunchTarget(cfg api.Config, target string) string {
	// 1. Check if target matches a configured ProtectedApp ID.
	for _, app := range cfg.EffectiveProtectedApps() {
		if strings.EqualFold(app.ID, target) || strings.EqualFold(app.Name, target) {
			if app.LaunchPath != "" {
				return app.LaunchPath
			}
			if guessed := guessPresetExe(app.ID); guessed != "" {
				return guessed
			}
		}
	}
	// 2. Direct path to an executable.
	if _, err := os.Stat(target); err == nil {
		return target
	}
	return guessPresetExe(target)
}

func guessPresetExe(id string) string {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		return ""
	}
	var candidates []string
	switch strings.ToLower(id) {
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
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func usage() {
	fmt.Println(`BubbleDouble CLI & Universal Gatekeeper

Usage:
  bubbled-ctl status
  bubbled-ctl test-proxy 'user:pass@ip:port' | --file <path>
  bubbled-ctl set-proxy  'user:pass@ip:port' | --file <path>
  bubbled-ctl vless-status
  bubbled-ctl import-vless '<sub-url-or-vless-uri>' | --file <path>
  bubbled-ctl select-vless <node-id>
  bubbled-ctl disable-vless
  bubbled-ctl set-mode <all_proxy|split_vless|direct_default>
  bubbled-ctl doctor
  bubbled-ctl connections
  bubbled-ctl logs [svc|singbox|xray]
  bubbled-ctl launch <app-id|path\to\app.exe> [args...]
  bubbled-ctl enable
  bubbled-ctl disable
  bubbled-ctl emergency-reset   (run as Administrator to strip all WFP filters)`)
}

func must(err error) {
	if err != nil {
		fatalf("%v", err)
	}
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "ERROR: "+format+"\n", args...)
	os.Exit(1)
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
