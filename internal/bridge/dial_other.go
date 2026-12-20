//go:build !windows

package bridge

import (
	"context"
	"net"
	"time"
)

func dialUpstreamTCP(ctx context.Context, addr string, timeout time.Duration, _ bool) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	return dialer.DialContext(ctx, "tcp", addr)
}
