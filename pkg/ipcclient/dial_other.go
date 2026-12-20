//go:build !windows

package ipcclient

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"time"
)

func defaultAddr() string { return filepath.Join(os.TempDir(), "bubbledouble.sock") }

func dial(ctx context.Context, addr string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", addr)
}
