//go:build windows

package autostart

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	runKeyPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	uiValueName  = "BubbleDoubleUI"
)

// IsUIEnabled checks whether BubbleDouble UI is registered in the current user's Windows Run key.
func IsUIEnabled() (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("open Run key: %w", err)
	}
	defer k.Close()

	val, _, err := k.GetStringValue(uiValueName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read Run value: %w", err)
	}
	return strings.TrimSpace(val) != "", nil
}

// SetUIEnabled adds or removes BubbleDouble UI ("<exePath>" --minimized) in HKCU\...\Run.
func SetUIEnabled(enable bool, exePath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open Run key for write: %w", err)
	}
	defer k.Close()

	if !enable {
		err := k.DeleteValue(uiValueName)
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("delete Run value: %w", err)
		}
		return nil
	}

	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return fmt.Errorf("empty UI executable path")
	}
	cmd := fmt.Sprintf(`"%s" --minimized`, exePath)
	if err := k.SetStringValue(uiValueName, cmd); err != nil {
		return fmt.Errorf("write Run value: %w", err)
	}
	return nil
}

// IsServiceAutoStart returns true when the Windows service StartType is Automatic.
func IsServiceAutoStart(serviceName string) (bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return false, fmt.Errorf("open service %s: %w", serviceName, err)
	}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return false, fmt.Errorf("query service config: %w", err)
	}
	return cfg.StartType == mgr.StartAutomatic, nil
}

// SetServiceAutoStart switches the Windows service between Automatic and Manual startup.
func SetServiceAutoStart(serviceName string, enable bool) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect SCM: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("open service %s: %w", serviceName, err)
	}
	defer s.Close()

	cfg, err := s.Config()
	if err != nil {
		return fmt.Errorf("query service config: %w", err)
	}
	if enable {
		cfg.StartType = mgr.StartAutomatic
	} else {
		cfg.StartType = mgr.StartManual
	}
	if err := s.UpdateConfig(cfg); err != nil {
		return fmt.Errorf("update service start type: %w", err)
	}
	return nil
}
