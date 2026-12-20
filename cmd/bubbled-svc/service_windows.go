//go:build windows

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bubbledouble/bubbledouble/internal/service"
	"github.com/bubbledouble/bubbledouble/internal/wfp"
	"github.com/bubbledouble/bubbledouble/pkg/api"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func isWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type winServiceHandler struct {
	opts service.Options
}

func (h *winServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	ctrl, err := service.NewController(h.opts)
	if err != nil {
		return false, 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ctrl.Start(ctx); err != nil {
		return false, 2
	}

	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for req := range r {
		switch req.Cmd {
		case svc.Interrogate:
			s <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			s <- svc.Status{State: svc.StopPending}
			cancel()
			ctrl.Stop()
			return false, 0
		}
	}
	return false, 0
}

func runWindowsService(opts service.Options) error {
	return svc.Run(api.ServiceName, &winServiceHandler{opts: opts})
}

func installService(opts service.Options) error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	if existing, err := m.OpenService(api.ServiceName); err == nil {
		_ = existing.Close()
		return fmt.Errorf("service %s already exists", api.ServiceName)
	}

	svcArgs := []string{"--data-dir", opts.DataDir}
	if opts.TestAllowRDP {
		svcArgs = append(svcArgs, "--test-allow-rdp")
	}
	if len(opts.TestAllowRDPCIDRs) > 0 {
		svcArgs = append(svcArgs, "--test-allow-rdp-cidr", strings.Join(opts.TestAllowRDPCIDRs, ","))
	}

	s, err := m.CreateService(
		api.ServiceName,
		exePath,
		mgr.Config{
			DisplayName:      "BubbleDouble Network Isolation Service",
			Description:      "Fail-closed TUN + WFP kill-switch and Antigravity watchdog service.",
			StartType:        mgr.StartAutomatic,
			ServiceStartName: "LocalSystem",
		},
		svcArgs...,
	)
	if err != nil {
		return fmt.Errorf("CreateService: %w", err)
	}
	defer s.Close()

	// Configure automatic SCM recovery on unexpected crashes.
	recovery := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}
	_ = s.SetRecoveryActions(recovery, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
	return nil
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM (run as Administrator): %w", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(api.ServiceName); err == nil {
		_, _ = s.Control(svc.Stop)
		time.Sleep(1500 * time.Millisecond)
		err = s.Delete()
		_ = s.Close()
		if err != nil {
			return fmt.Errorf("delete service: %w", err)
		}
	}
	// Guarantee WFP sublayer is removed on uninstall so host network is cleanly restored.
	_ = wfp.NewManager().RemoveAll()
	return nil
}
