package bridge

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bubbledouble/bubbledouble/pkg/api"
)

// startMockUpstreamSOCKS5 starts a local SOCKS5 server requiring user/pass auth
// that optionally drops the first N connections (simulating provider Connection refused bursts).
func startMockUpstreamSOCKS5(t *testing.T, wantUser, wantPass string, failFirst int32) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var attempts atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := attempts.Add(1)
			if n <= failFirst {
				_ = c.Close()
				continue
			}
			go handleMockSocks(c, wantUser, wantPass)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = ln.Close() }
}

func handleMockSocks(c net.Conn, wantUser, wantPass string) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Require username/password auth (0x02).
	_, _ = c.Write([]byte{0x05, 0x02})

	authHdr := make([]byte, 2)
	if _, err := io.ReadFull(c, authHdr); err != nil {
		return
	}
	uBuf := make([]byte, int(authHdr[1]))
	if _, err := io.ReadFull(c, uBuf); err != nil {
		return
	}
	var pLen [1]byte
	if _, err := io.ReadFull(c, pLen[:]); err != nil {
		return
	}
	pBuf := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(c, pBuf); err != nil {
		return
	}

	if string(uBuf) != wantUser || string(pBuf) != wantPass {
		_, _ = c.Write([]byte{0x01, 0x01}) // auth failed
		return
	}
	_, _ = c.Write([]byte{0x01, 0x00}) // auth ok

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var dest string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		_, _ = io.ReadFull(c, b)
		dest = net.IP(b).String()
	case 0x03:
		var ln [1]byte
		_, _ = io.ReadFull(c, ln[:])
		b := make([]byte, int(ln[0]))
		_, _ = io.ReadFull(c, b)
		dest = string(b)
	}
	var p [2]byte
	_, _ = io.ReadFull(c, p[:])
	port := binary.BigEndian.Uint16(p[:])

	target, err := net.DialTimeout("tcp", net.JoinHostPort(dest, itoa(int(port))), 2*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer target.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	pipeBidirectional(c, target)
}

func itoa(n int) string {
	return string([]byte{byte('0' + (n/10000)%10), byte('0' + (n/1000)%10), byte('0' + (n/100)%10), byte('0' + (n/10)%10), byte('0' + n%10)})
}

func TestRelayRetriesAndTunneling(t *testing.T) {
	// Echo target server.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	// Upstream drops first 2 attempts, succeeds on 3rd.
	upHost, upPort, stopUp := startMockUpstreamSOCKS5(t, "alice", "s3cr3t", 2)
	defer stopUp()

	relay := NewRelay("127.0.0.1:0", "127.0.0.1:0", nil)
	relay.SetUpstream(&api.ProxyCredentials{
		Host:     upHost,
		Port:     upPort,
		Username: "alice",
		Password: "s3cr3t",
	})
	if err := relay.Start(); err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	// Connect through the local relay (no-auth) -> upstream (auth + retries) -> echo server.
	relayHost, relayPortStr, _ := net.SplitHostPort(relay.SocksAddr())
	var relayPort int
	for _, ch := range relayPortStr {
		relayPort = relayPort*10 + int(ch-'0')
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialUpstreamWithRetries(ctx, api.ProxyCredentials{Host: relayHost, Port: relayPort}, "127.0.0.1", echoAddr.Port, 1)
	if err != nil {
		t.Fatalf("expected relay tunnel to succeed after upstream retries, got %v", err)
	}
	defer conn.Close()

	want := "hello-bubbledouble"
	if _, err := conn.Write([]byte(want)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != want {
		t.Fatalf("got %q, want %q", string(buf), want)
	}
}

func TestRelayAuthRejectFailsFast(t *testing.T) {
	upHost, upPort, stopUp := startMockUpstreamSOCKS5(t, "alice", "right-pass", 0)
	defer stopUp()

	start := time.Now()
	_, err := DialUpstreamWithRetries(context.Background(), api.ProxyCredentials{
		Host:     upHost,
		Port:     upPort,
		Username: "alice",
		Password: "wrong-pass",
	}, "1.1.1.1", 443, 3)
	if err == nil {
		t.Fatal("expected auth failure")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("auth rejection should fail fast without retry backoff, took %s", time.Since(start))
	}
}
