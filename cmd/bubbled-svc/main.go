package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bubbledouble/bubbledouble/internal/service"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

func main() {
	// Support both `bubbled-svc install --test-allow-rdp` and `bubbled-svc --test-allow-rdp install`.
	subcmd := ""
	rawArgs := os.Args[1:]
	if len(rawArgs) > 0 && !strings.HasPrefix(rawArgs[0], "-") {
		subcmd = strings.ToLower(rawArgs[0])
		rawArgs = rawArgs[1:]
	}

	fs := flag.NewFlagSet("bubbled-svc", flag.ExitOnError)
	console := fs.Bool("console", false, "run interactively in console instead of Windows SCM")
	dataDir := fs.String("data-dir", api.ProgramDataDir, "data directory for config, secrets, and logs")
	testAllowRDP := fs.Bool("test-allow-rdp", false, "TEST/VPS ONLY: preserve RDP (port 3389 + auto-detected client IP) across TUN and WFP")
	testAllowRDPCIDR := fs.String("test-allow-rdp-cidr", "", "TEST/VPS ONLY: comma-separated admin IP/CIDR(s) allowed to reach RDP directly (e.g. 203.0.113.5/32)")
	_ = fs.Parse(rawArgs)

	if subcmd == "" && fs.NArg() > 0 {
		subcmd = strings.ToLower(fs.Arg(0))
	}

	rdpCIDRs := parseCSV(*testAllowRDPCIDR)
	if len(rdpCIDRs) > 0 {
		*testAllowRDP = true
	}

	opts := service.Options{
		DataDir:           *dataDir,
		MirrorStdout:      true,
		TestAllowRDP:      *testAllowRDP,
		TestAllowRDPCIDRs: rdpCIDRs,
	}

	if subcmd != "" {
		switch subcmd {
		case "install":
			if err := installService(opts); err != nil {
				fmt.Fprintf(os.Stderr, "install failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("BubbleDoubleSvc installed successfully.")
			if opts.TestAllowRDP {
				fmt.Printf("WARNING: installed with --test-allow-rdp (cidrs=%v) for VPS/RDP testing.\n", opts.TestAllowRDPCIDRs)
			}
			return
		case "uninstall":
			if err := uninstallService(); err != nil {
				fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
				os.Exit(1)
			}
			fmt.Println("BubbleDoubleSvc uninstalled successfully.")
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q (supported: install, uninstall)\n", subcmd)
			os.Exit(2)
		}
	}

	if !*console && isWindowsService() {
		opts.MirrorStdout = false
		if err := runWindowsService(opts); err != nil {
			fmt.Fprintf(os.Stderr, "service error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctrl, err := service.NewController(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init failed: %v\n", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := ctrl.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "start failed: %v\n", err)
		os.Exit(1)
	}
	<-ctx.Done()
	ctrl.Stop()
}

func parseCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
