//go:build !windows

package main

import (
	"fmt"

	"github.com/bubbledouble/bubbledouble/internal/service"
)

func isWindowsService() bool { return false }

func runWindowsService(_ service.Options) error {
	return fmt.Errorf("Windows Service mode is only available on Windows")
}

func installService(_ service.Options) error {
	return fmt.Errorf("service installation is only available on Windows")
}

func uninstallService() error {
	return fmt.Errorf("service removal is only available on Windows")
}
