package ipc

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func testIPCAddr() string {
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\bubbledouble-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	}
	return ""
}

func TestIPCRoundTrip(t *testing.T) {
	addr := testIPCAddr()
	if addr == "" {
		addr = filepath.Join(t.TempDir(), "test.sock")
	}
	srv := NewServer(addr)
	srv.Handle("ping", func(_ context.Context, _ []byte) (any, error) {
		return map[string]string{"pong": "ok"}, nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start ipc server: %v", err)
	}
	defer srv.Stop()

	client := NewClient(addr)
	var out map[string]string
	if err := client.Call(ctx, "ping", nil, &out); err != nil {
		t.Fatalf("ipc call failed: %v", err)
	}
	if out["pong"] != "ok" {
		t.Fatalf("unexpected response: %+v", out)
	}
}
