package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/bubbledouble/bubbledouble/pkg/api"
)

// Handler processes an IPC method call and returns JSON-serializable payload.
type Handler func(ctx context.Context, rawParams []byte) (any, error)

// Server serves JSON-RPC requests over a local OS pipe (Named Pipe on Windows, Unix socket on Linux).
type Server struct {
	addr     string
	handlers map[string]Handler
	mu       sync.Mutex
	ln       net.Listener
	wg       sync.WaitGroup
}

func NewServer(addr string) *Server {
	if addr == "" {
		addr = defaultPipeAddr()
	}
	return &Server{
		addr:     addr,
		handlers: make(map[string]Handler),
	}
}

func (s *Server) Handle(method string, h Handler) {
	s.handlers[method] = h
}

func (s *Server) Start(ctx context.Context) error {
	ln, err := listenIPC(s.addr)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
					return
				}
				continue
			}
			go s.serveConn(ctx, conn)
		}
	}()
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	var req api.IPCRequest
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		return
	}

	var resp api.IPCResponse
	h, ok := s.handlers[req.Method]
	if !ok {
		resp = api.IPCResponse{OK: false, Error: fmt.Sprintf("unknown method %q", req.Method)}
	} else {
		data, err := h(ctx, req.Params)
		if err != nil {
			resp = api.IPCResponse{OK: false, Error: err.Error()}
		} else {
			var raw []byte
			if data != nil {
				raw, err = json.Marshal(data)
				if err != nil {
					resp = api.IPCResponse{OK: false, Error: fmt.Sprintf("marshal response: %v", err)}
				} else {
					resp = api.IPCResponse{OK: true, Data: raw}
				}
			} else {
				resp = api.IPCResponse{OK: true}
			}
		}
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

// Client invokes RPC methods on the running BubbleDouble service.
type Client struct {
	addr string
}

func NewClient(addr string) *Client {
	if addr == "" {
		addr = defaultPipeAddr()
	}
	return &Client{addr: addr}
}

func (c *Client) Call(ctx context.Context, method string, params any, out any) error {
	conn, err := dialIPC(ctx, c.addr)
	if err != nil {
		return fmt.Errorf("connect to BubbleDouble service (%s): %w", c.addr, err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}

	var rawParams []byte
	if params != nil {
		rawParams, err = json.Marshal(params)
		if err != nil {
			return fmt.Errorf("marshal params: %w", err)
		}
	}

	req := api.IPCRequest{Method: method, Params: rawParams}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return fmt.Errorf("send ipc request: %w", err)
	}

	var resp api.IPCResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("read ipc response: %w", err)
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	if out != nil && len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return fmt.Errorf("decode ipc response: %w", err)
		}
	}
	return nil
}
