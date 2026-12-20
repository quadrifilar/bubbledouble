package ipcclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bubbledouble/bubbledouble/pkg/api"
)

// Client calls JSON-RPC methods exposed by BubbleDoubleSvc over Named Pipe.
type Client struct {
	addr string
}

func New(addr string) *Client {
	if addr == "" {
		addr = defaultAddr()
	}
	return &Client{addr: addr}
}

func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	conn, err := dial(ctx, c.addr)
	if err != nil {
		return fmt.Errorf("BubbleDouble service unreachable (%s): %w", c.addr, err)
	}
	defer conn.Close()

	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}

	var raw []byte
	if params != nil {
		raw, err = json.Marshal(params)
		if err != nil {
			return err
		}
	}
	if err := json.NewEncoder(conn).Encode(api.IPCRequest{Method: method, Params: raw}); err != nil {
		return err
	}
	var resp api.IPCResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		return json.Unmarshal(resp.Data, out)
	}
	return nil
}
