package bridge

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bubbledouble/bubbledouble/pkg/api"
)

const (
	handshakeTimeout = 20 * time.Second
	defaultRetries   = 3
)

var retryBackoff = []time.Duration{
	200 * time.Millisecond,
	600 * time.Millisecond,
	1200 * time.Millisecond,
}

// ErrAuthRejected signals that the upstream SOCKS5 proxy rejected credentials (do NOT retry).
var ErrAuthRejected = errors.New("upstream SOCKS5 authentication rejected")

// ErrNotSOCKS5 signals the upstream did not speak SOCKS5 (do NOT retry).
var ErrNotSOCKS5 = errors.New("upstream did not reply with SOCKS5 version 0x05")

// LogFunc receives non-sensitive diagnostic messages.
type LogFunc func(component, format string, args ...any)

// Relay is a resilient, fail-closed local SOCKS5 (and optional diagnostic HTTP) proxy
// that forwards traffic to an authenticated upstream SOCKS5 proxy with retries.
// It replaces both `gost` and `socks5-bridge.py` from the old architecture.
type Relay struct {
	socksAddr string
	httpAddr  string
	retries   int
	logf      LogFunc

	upstream  atomic.Pointer[api.ProxyCredentials]
	bypassTUN atomic.Bool

	mu       sync.Mutex
	socksLn  net.Listener
	httpLn   net.Listener
	wg       sync.WaitGroup
	stopping atomic.Bool
}

// NewRelay constructs a new Relay listening on loopback addresses only.
func NewRelay(socksAddr, httpAddr string, logf LogFunc) *Relay {
	if logf == nil {
		logf = func(string, string, ...any) {}
	}
	r := &Relay{
		socksAddr: socksAddr,
		httpAddr:  httpAddr,
		retries:   defaultRetries,
		logf:      logf,
	}
	r.bypassTUN.Store(true)
	return r
}

// SetBypassTUN controls whether upstream proxy dials bind directly to the physical non-TUN NIC.
// Keep true for direct proxy reachability; set false only when ProxyDetourVLESS is enabled.
func (r *Relay) SetBypassTUN(bypass bool) {
	r.bypassTUN.Store(bypass)
}

// SetUpstream atomically swaps upstream SOCKS5 credentials without restarting listeners.
func (r *Relay) SetUpstream(creds *api.ProxyCredentials) {
	if creds == nil {
		r.upstream.Store(nil)
		return
	}
	cp := *creds
	r.upstream.Store(&cp)
}

// Upstream returns the currently configured upstream credentials (or nil).
func (r *Relay) Upstream() *api.ProxyCredentials {
	return r.upstream.Load()
}

// SocksAddr returns the actual bound SOCKS5 listener address (useful in tests with :0).
func (r *Relay) SocksAddr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.socksLn != nil {
		return r.socksLn.Addr().String()
	}
	return r.socksAddr
}

// HTTPAddr returns the actual bound HTTP listener address (if enabled).
func (r *Relay) HTTPAddr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.httpLn != nil {
		return r.httpLn.Addr().String()
	}
	return r.httpAddr
}

// Start binds localhost listeners and starts accepting connections.
func (r *Relay) Start() error {
	if err := ensureLoopback(r.socksAddr); err != nil {
		return fmt.Errorf("socks5 listen addr: %w", err)
	}
	sLn, err := net.Listen("tcp", r.socksAddr)
	if err != nil {
		return fmt.Errorf("listen socks5 %s: %w", r.socksAddr, err)
	}

	var hLn net.Listener
	if r.httpAddr != "" {
		if err := ensureLoopback(r.httpAddr); err != nil {
			_ = sLn.Close()
			return fmt.Errorf("http listen addr: %w", err)
		}
		hLn, err = net.Listen("tcp", r.httpAddr)
		if err != nil {
			_ = sLn.Close()
			return fmt.Errorf("listen http %s: %w", r.httpAddr, err)
		}
	}

	r.mu.Lock()
	r.socksLn = sLn
	r.httpLn = hLn
	r.stopping.Store(false)
	r.mu.Unlock()

	r.logf("relay", "SOCKS5 listener started on %s (loopback only, no auth)", sLn.Addr().String())
	r.wg.Add(1)
	go r.acceptLoop(sLn, r.handleSocks5)

	if hLn != nil {
		r.logf("relay", "HTTP diagnostic listener started on %s (loopback only)", hLn.Addr().String())
		r.wg.Add(1)
		go r.acceptLoop(hLn, r.handleHTTP)
	}
	return nil
}

// Stop closes listeners and waits briefly for handlers.
func (r *Relay) Stop() {
	r.stopping.Store(true)
	r.mu.Lock()
	if r.socksLn != nil {
		_ = r.socksLn.Close()
	}
	if r.httpLn != nil {
		_ = r.httpLn.Close()
	}
	r.mu.Unlock()
	r.wg.Wait()
}

func (r *Relay) acceptLoop(ln net.Listener, handler func(net.Conn)) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if r.stopping.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go handler(conn)
	}
}

func ensureLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to bind non-loopback address %q", addr)
	}
	return nil
}

// DialTCPDirect opens a raw TCP connection, optionally bound directly to the physical non-TUN NIC on Windows.
func DialTCPDirect(ctx context.Context, addr string, timeout time.Duration, bypassTUN bool) (net.Conn, error) {
	return dialUpstreamTCP(ctx, addr, timeout, bypassTUN)
}

// DialUpstreamWithRetries connects to destHost:destPort through the upstream SOCKS5 proxy,
// binding the upstream TCP socket directly to the physical non-TUN interface on Windows.
func DialUpstreamWithRetries(ctx context.Context, creds api.ProxyCredentials, destHost string, destPort int, retries int) (net.Conn, error) {
	return DialUpstreamWithOptions(ctx, creds, destHost, destPort, retries, true)
}

// DialUpstreamWithOptions allows controlling whether the upstream TCP socket bypasses BubbleDoubleTUN.
func DialUpstreamWithOptions(ctx context.Context, creds api.ProxyCredentials, destHost string, destPort int, retries int, bypassTUN bool) (net.Conn, error) {
	if retries < 1 {
		retries = 1
	}
	var lastErr error
	for attempt := 0; attempt < retries; attempt++ {
		conn, err := dialUpstreamOnce(ctx, creds, destHost, destPort, bypassTUN)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		// Auth errors and protocol errors will never succeed on retry.
		if errors.Is(err, ErrAuthRejected) || errors.Is(err, ErrNotSOCKS5) {
			return nil, err
		}
		if attempt < retries-1 {
			backoff := retryBackoff[min(attempt, len(retryBackoff)-1)]
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}
	}
	return nil, lastErr
}

func dialUpstreamOnce(ctx context.Context, creds api.ProxyCredentials, destHost string, destPort int, bypassTUN bool) (net.Conn, error) {
	conn, err := dialUpstreamTCP(ctx, creds.Address(), handshakeTimeout, bypassTUN)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", creds.Address(), err)
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = conn.Close()
		}
	}()

	deadline := time.Now().Add(handshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	// 1. Greeting: offer no-auth (0x00) and username/password (0x02).
	if creds.Username != "" {
		if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			return nil, fmt.Errorf("write socks5 greeting: %w", err)
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return nil, fmt.Errorf("write socks5 greeting: %w", err)
		}
	}

	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, fmt.Errorf("read socks5 greeting reply: %w", err)
	}
	if reply[0] != 0x05 {
		return nil, fmt.Errorf("%w: got 0x%02x", ErrNotSOCKS5, reply[0])
	}

	switch reply[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		uBytes := []byte(creds.Username)
		pBytes := []byte(creds.Password)
		if len(uBytes) > 255 || len(pBytes) > 255 {
			return nil, fmt.Errorf("credentials exceed 255 bytes")
		}
		buf := make([]byte, 0, 3+len(uBytes)+len(pBytes))
		buf = append(buf, 0x01, byte(len(uBytes)))
		buf = append(buf, uBytes...)
		buf = append(buf, byte(len(pBytes)))
		buf = append(buf, pBytes...)
		if _, err := conn.Write(buf); err != nil {
			return nil, fmt.Errorf("write socks5 auth: %w", err)
		}
		authReply := make([]byte, 2)
		if _, err := io.ReadFull(conn, authReply); err != nil {
			return nil, fmt.Errorf("read socks5 auth reply: %w", err)
		}
		if authReply[1] != 0x00 {
			return nil, fmt.Errorf("%w (status=0x%02x)", ErrAuthRejected, authReply[1])
		}
	default:
		return nil, fmt.Errorf("%w (unsupported method=0x%02x)", ErrAuthRejected, reply[1])
	}

	// 2. CONNECT request (prefer ATYP=0x03 domain for remote DNS resolution, IPv4/IPv6 if IP literal).
	req := make([]byte, 0, 7+len(destHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(destHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(destHost) > 255 {
			return nil, fmt.Errorf("destination hostname exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(destHost)))
		req = append(req, destHost...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(destPort))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("write socks5 CONNECT: %w", err)
	}

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, fmt.Errorf("read socks5 CONNECT header: %w", err)
	}
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("%w: CONNECT reply ver=0x%02x", ErrNotSOCKS5, hdr[0])
	}
	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("upstream SOCKS5 CONNECT failed (rep=0x%02x)", hdr[1])
	}

	switch hdr[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 4+2)); err != nil {
			return nil, fmt.Errorf("read ipv4 bound addr: %w", err)
		}
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(conn, ln[:]); err != nil {
			return nil, fmt.Errorf("read domain len: %w", err)
		}
		if _, err := io.ReadFull(conn, make([]byte, int(ln[0])+2)); err != nil {
			return nil, fmt.Errorf("read domain bound addr: %w", err)
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 16+2)); err != nil {
			return nil, fmt.Errorf("read ipv6 bound addr: %w", err)
		}
	default:
		return nil, fmt.Errorf("unknown SOCKS5 ATYP 0x%02x", hdr[3])
	}

	// Clear handshake deadline before streaming (lesson from socks5-bridge.py: long SSE pauses!).
	_ = conn.SetDeadline(time.Time{})
	closeOnErr = false
	return conn, nil
}

// ProbeUpstream runs a full SOCKS5 handshake + CONNECT probe (used by Watchdog and pre-flight checks).
func ProbeUpstream(ctx context.Context, creds api.ProxyCredentials, probeTarget string) (time.Duration, error) {
	host, portStr, err := net.SplitHostPort(probeTarget)
	if err != nil {
		return 0, fmt.Errorf("invalid probe target %q: %w", probeTarget, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("invalid probe port %q: %w", portStr, err)
	}
	start := time.Now()
	conn, err := dialUpstreamOnce(ctx, creds, host, port, true)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return time.Since(start), nil
}

// ProbeExitIP fetches the public egress IP through the given SOCKS5 credentials via HTTPS.
func ProbeExitIP(ctx context.Context, creds api.ProxyCredentials) (string, time.Duration, error) {
	start := time.Now()
	transport := &http.Transport{
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil {
				return nil, err
			}
			return DialUpstreamWithRetries(dialCtx, creds, host, port, 1)
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", 0, err
	}
	ip := strings.TrimSpace(string(body))
	if net.ParseIP(ip) == nil {
		return "", 0, fmt.Errorf("unexpected exit IP response: %q", ip)
	}
	return ip, time.Since(start), nil
}

func (r *Relay) handleSocks5(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))

	head := make([]byte, 2)
	if _, err := io.ReadFull(client, head); err != nil || head[0] != 0x05 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	// Reply: no authentication required (loopback listener only).
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(client, req); err != nil || req[0] != 0x05 {
		return
	}
	cmd, atyp := req[1], req[3]
	if cmd != 0x01 { // Only CONNECT (TCP). Reject UDP ASSOCIATE cleanly.
		writeSocks5Reply(client, 0x07)
		return
	}

	var destHost string
	switch atyp {
	case 0x01:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(client, addr); err != nil {
			return
		}
		destHost = net.IP(addr).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(client, ln[:]); err != nil {
			return
		}
		dom := make([]byte, int(ln[0]))
		if _, err := io.ReadFull(client, dom); err != nil {
			return
		}
		destHost = string(dom)
	case 0x04:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(client, addr); err != nil {
			return
		}
		destHost = net.IP(addr).String()
	default:
		writeSocks5Reply(client, 0x08)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	destPort := int(binary.BigEndian.Uint16(portBuf[:]))

	creds := r.Upstream()
	if creds == nil {
		r.logf("relay", "CONNECT %s:%d rejected: upstream not configured", destHost, destPort)
		writeSocks5Reply(client, 0x01)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	up, err := DialUpstreamWithOptions(ctx, *creds, destHost, destPort, r.retries, r.bypassTUN.Load())
	cancel()
	if err != nil {
		r.logf("relay", "CONNECT %s:%d failed: %v", destHost, destPort, err)
		writeSocks5Reply(client, 0x01) // fail-closed
		return
	}
	defer up.Close()

	writeSocks5Reply(client, 0x00)
	_ = client.SetDeadline(time.Time{})
	pipeBidirectional(client, up)
}

func writeSocks5Reply(conn net.Conn, rep byte) {
	_, _ = conn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func (r *Relay) handleHTTP(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(handshakeTimeout))

	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	creds := r.Upstream()
	if creds == nil {
		_, _ = client.Write([]byte("HTTP/1.1 503 Service Unavailable\r\n\r\n"))
		return
	}

	if req.Method == http.MethodConnect {
		host, portStr, err := net.SplitHostPort(req.Host)
		if err != nil {
			host = req.Host
			portStr = "443"
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			_, _ = client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		up, err := DialUpstreamWithOptions(ctx, *creds, host, port, r.retries, r.bypassTUN.Load())
		cancel()
		if err != nil {
			r.logf("relay", "HTTP CONNECT %s:%d failed: %v", host, port, err)
			_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			return
		}
		defer up.Close()

		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_ = client.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			buffered, _ := br.Peek(br.Buffered())
			_, _ = up.Write(buffered)
			_, _ = br.Discard(len(buffered))
		}
		pipeBidirectional(client, up)
		return
	}

	// Plain HTTP proxy request (for diagnostics like curl -x http://127.0.0.1:3128 http://...).
	host := req.URL.Hostname()
	portStr := req.URL.Port()
	if portStr == "" {
		portStr = "80"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || host == "" {
		_, _ = client.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	up, err := DialUpstreamWithOptions(ctx, *creds, host, port, r.retries, r.bypassTUN.Load())
	cancel()
	if err != nil {
		_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer up.Close()

	req.RequestURI = ""
	if err := req.Write(up); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})
	pipeBidirectional(client, up)
}

func pipeBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	wg.Wait()
}
