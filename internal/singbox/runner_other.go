//go:build !windows

package singbox

import (
	"context"
	"fmt"
	"path/filepath"
	"time"
)

type LogFunc func(component, format string, args ...any)

type Runner struct {
	coreDir string
	binName string
}

func NewRunner(coreDir string, _ LogFunc) *Runner {
	return &Runner{coreDir: coreDir, binName: "sing-box.exe"}
}

func NewXrayRunner(coreDir string, _ LogFunc) *Runner {
	return &Runner{coreDir: coreDir, binName: "xray.exe"}
}

func (r *Runner) BinaryPath() string {
	return filepath.Join(r.coreDir, r.binName)
}

func (r *Runner) Start(_ string) error {
	return fmt.Errorf("sing-box runner is only supported on Windows")
}

func (r *Runner) Stop() {}

func (r *Runner) Running() bool { return false }

func WaitForTunLUID(_ context.Context, _ string, _ time.Duration) (uint64, error) {
	return 0, fmt.Errorf("Wintun LUID lookup is only supported on Windows")
}

func LookupInterfaceLUID(_ string) (uint64, error) {
	return 0, fmt.Errorf("Wintun LUID lookup is only supported on Windows")
}
