package logging

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBytes   = 10 * 1024 * 1024 // 10 MiB
	defaultMaxBackups = 5
)

// RotatingWriter is a thread-safe UTF-8 (no BOM) log writer with size-based rotation
// and automatic secret redaction.
type RotatingWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	file       *os.File
	size       int64
	secrets    []string
	mirror     io.Writer
}

// NewRotatingWriter opens or creates the log file and ensures parent directories exist.
func NewRotatingWriter(path string, mirror io.Writer) (*RotatingWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	rw := &RotatingWriter{
		path:       path,
		maxBytes:   defaultMaxBytes,
		maxBackups: defaultMaxBackups,
		mirror:     mirror,
	}
	if err := rw.openLocked(); err != nil {
		return nil, err
	}
	return rw, nil
}

// AddSecret registers a sensitive value (e.g. proxy password) that will be masked as "***"
// if it ever appears in log output.
func (rw *RotatingWriter) AddSecret(secret string) {
	if len(secret) < 3 {
		return
	}
	rw.mu.Lock()
	defer rw.mu.Unlock()
	for _, existing := range rw.secrets {
		if existing == secret {
			return
		}
	}
	rw.secrets = append(rw.secrets, secret)
}

func (rw *RotatingWriter) openLocked() error {
	f, err := os.OpenFile(rw.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	rw.file = f
	rw.size = info.Size()
	return nil
}

func (rw *RotatingWriter) rotateLocked() error {
	if rw.file != nil {
		_ = rw.file.Close()
		rw.file = nil
	}
	for i := rw.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", rw.path, i)
		dst := fmt.Sprintf("%s.%d", rw.path, i+1)
		_ = os.Remove(dst)
		_ = os.Rename(src, dst)
	}
	_ = os.Rename(rw.path, rw.path+".1")
	return rw.openLocked()
}

func (rw *RotatingWriter) Write(p []byte) (int, error) {
	rw.mu.Lock()
	defer rw.mu.Unlock()

	msg := string(p)
	for _, s := range rw.secrets {
		if strings.Contains(msg, s) {
			msg = strings.ReplaceAll(msg, s, "***")
		}
	}
	out := []byte(msg)

	if rw.file == nil {
		if err := rw.openLocked(); err != nil {
			return 0, err
		}
	}
	if rw.size+int64(len(out)) > rw.maxBytes {
		if err := rw.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := rw.file.Write(out)
	rw.size += int64(n)
	if rw.mirror != nil {
		_, _ = rw.mirror.Write(out)
	}
	return len(p), err
}

// Logf writes a timestamped log line.
func (rw *RotatingWriter) Logf(component, format string, args ...any) {
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	line := fmt.Sprintf("[%s] [%s] %s\n", ts, component, fmt.Sprintf(format, args...))
	_, _ = rw.Write([]byte(line))
}

// Close closes the underlying log file.
func (rw *RotatingWriter) Close() error {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.file != nil {
		err := rw.file.Close()
		rw.file = nil
		return err
	}
	return nil
}

// TailFile reads the last maxLines lines from a UTF-8 log file.
func TailFile(path string, maxLines int) ([]string, error) {
	if maxLines <= 0 {
		maxLines = 100
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := strings.TrimRight(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if text == "" {
		return []string{}, nil
	}
	lines := strings.Split(text, "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines, nil
}
