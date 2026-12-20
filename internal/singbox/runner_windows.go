//go:build windows

package singbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/bubbledouble/bubbledouble/pkg/api"
	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procConvertInterfaceAliasToLuid = modIPHlpAPI.NewProc("ConvertInterfaceAliasToLuid")
)

// LogFunc receives non-sensitive lifecycle logs.
type LogFunc func(component, format string, args ...any)

// Runner supervises sing-box.exe (or optional xray.exe) inside a Windows Job Object so it never survives a service crash.
type Runner struct {
	mu       sync.Mutex
	coreDir  string
	binName  string
	logf     LogFunc
	cmd      *exec.Cmd
	job      windows.Handle
	running  bool
	exitedCh chan struct{}
}

func NewRunner(coreDir string, logf LogFunc) *Runner {
	return NewBinaryRunner(coreDir, "sing-box.exe", logf)
}

func NewXrayRunner(coreDir string, logf LogFunc) *Runner {
	return NewBinaryRunner(coreDir, "xray.exe", logf)
}

func NewBinaryRunner(coreDir, binName string, logf LogFunc) *Runner {
	if logf == nil {
		logf = func(string, string, ...any) {}
	}
	return &Runner{
		coreDir: coreDir,
		binName: binName,
		logf:    logf,
	}
}

func (r *Runner) BinaryPath() string {
	return filepath.Join(r.coreDir, r.binName)
}

// Start launches sing-box.exe with the given config path inside a kill-on-close Job Object.
func (r *Runner) Start(configPath string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.running {
		return nil
	}
	bin := r.BinaryPath()
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("sing-box binary not found at %s: %w", bin, err)
	}

	job, err := createKillOnCloseJob()
	if err != nil {
		return fmt.Errorf("create job object: %w", err)
	}

	cmd := exec.Command(bin, "run", "-c", configPath)
	cmd.Dir = r.coreDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}

	if err := cmd.Start(); err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("start sing-box.exe: %w", err)
	}

	pHandle, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		_ = windows.CloseHandle(job)
		return fmt.Errorf("open sing-box process for job assignment: %w", err)
	}
	assignErr := windows.AssignProcessToJobObject(job, pHandle)
	_ = windows.CloseHandle(pHandle)
	if assignErr != nil {
		_ = cmd.Process.Kill()
		_ = windows.CloseHandle(job)
		return fmt.Errorf("assign sing-box to job object: %w", assignErr)
	}

	r.cmd = cmd
	r.job = job
	r.running = true
	r.exitedCh = make(chan struct{})
	r.logf("core", "started %s (pid=%d, config=%s)", r.binName, cmd.Process.Pid, configPath)

	go func(c *exec.Cmd, done chan struct{}) {
		waitErr := c.Wait()
		r.mu.Lock()
		if r.cmd == c {
			r.running = false
		}
		r.mu.Unlock()
		r.logf("core", "%s exited (err=%v)", r.binName, waitErr)
		close(done)
	}(cmd, r.exitedCh)

	return nil
}

// Stop terminates sing-box.exe and closes its Job Object.
func (r *Runner) Stop() {
	r.mu.Lock()
	job := r.job
	cmd := r.cmd
	done := r.exitedCh
	r.job = 0
	r.cmd = nil
	r.running = false
	r.mu.Unlock()

	if job != 0 {
		_ = windows.TerminateJobObject(job, 0)
		_ = windows.CloseHandle(job)
	} else if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
}

// Running reports whether sing-box.exe is currently alive.
func (r *Runner) Running() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running
}

// WaitForTunLUID waits up to timeout for the Wintun interface to appear and returns its LUID.
func WaitForTunLUID(ctx context.Context, alias string, timeout time.Duration) (uint64, error) {
	if alias == "" {
		alias = api.TunInterface
	}
	deadline := time.Now().Add(timeout)
	for {
		if luid, err := LookupInterfaceLUID(alias); err == nil && luid != 0 {
			return luid, nil
		}
		if time.Now().After(deadline) {
			return 0, fmt.Errorf("TUN interface %q did not appear within %s", alias, timeout)
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// LookupInterfaceLUID resolves a Windows network adapter alias (e.g. "BubbleDoubleTUN") to its 64-bit LUID.
func LookupInterfaceLUID(alias string) (uint64, error) {
	aliasPtr, err := windows.UTF16PtrFromString(alias)
	if err != nil {
		return 0, err
	}
	var luid uint64
	r1, _, _ := procConvertInterfaceAliasToLuid.Call(
		uintptr(unsafe.Pointer(aliasPtr)),
		uintptr(unsafe.Pointer(&luid)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("ConvertInterfaceAliasToLuid(%q): code=%d", alias, r1)
	}
	return luid, nil
}

func createKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{
		BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{
			LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
		},
	}
	_, err = windows.SetInformationJobObject(
		job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}
