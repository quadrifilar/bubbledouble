//go:build windows

package ipcclient

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/bubbledouble/bubbledouble/pkg/api"
)

func defaultAddr() string { return api.PipeName }

func dial(ctx context.Context, addr string) (net.Conn, error) {
	timeout := 5 * time.Second
	if d, ok := ctx.Deadline(); ok {
		if rem := time.Until(d); rem > 0 && rem < timeout {
			timeout = rem
		}
	}
	return winio.DialPipe(addr, &timeout)
}
