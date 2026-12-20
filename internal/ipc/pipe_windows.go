//go:build windows

package ipc

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

func defaultPipeAddr() string {
	return api.PipeName
}

func listenIPC(addr string) (net.Listener, error) {
	// Allow SYSTEM, Administrators, and Authenticated Users (for local GUI/CLI) to connect.
	cfg := &winio.PipeConfig{
		SecurityDescriptor: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	}
	return winio.ListenPipe(addr, cfg)
}

func dialIPC(ctx context.Context, addr string) (net.Conn, error) {
	timeout := 5 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		if rem := time.Until(deadline); rem > 0 && rem < timeout {
			timeout = rem
		}
	}
	return winio.DialPipe(addr, &timeout)
}
