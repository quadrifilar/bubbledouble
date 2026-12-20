package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var uuidRe = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)

// SanitizeNodeName removes any embedded VLESS URI, user@host prefix, or UUID from a node/subscription name,
// keeping only the human-readable label (preferring the substring after the last '#').
func SanitizeNodeName(rawName, uuid, fallback string) string {
	s := strings.TrimSpace(rawName)
	if idx := strings.LastIndex(s, "#"); idx != -1 {
		if after := strings.TrimSpace(s[idx+1:]); after != "" {
			s = after
		} else {
			s = strings.TrimSpace(s[:idx])
		}
	}
	if strings.Contains(s, "%") {
		if unesc, err := url.PathUnescape(s); err == nil {
			s = strings.TrimSpace(unesc)
		}
	}
	// Strip scheme / query if a full URI leaked into the label.
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "vless://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://") {
		if qIdx := strings.Index(s, "?"); qIdx != -1 {
			s = s[:qIdx]
		}
		if schemeIdx := strings.Index(s, "://"); schemeIdx != -1 {
			s = s[schemeIdx+3:]
		}
	}
	if u := strings.TrimSpace(uuid); u != "" {
		// Case-insensitive literal removal in case a provider uses a non-standard UUID format.
		reExact := regexp.MustCompile("(?i)" + regexp.QuoteMeta(u))
		s = reExact.ReplaceAllString(s, "")
	}
	s = uuidRe.ReplaceAllString(s, "")

	// If stripping the UUID left a leading "@host" or punctuation artifacts, clean them up.
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, "@:/|_- ")
	s = strings.TrimRight(s, "@:/|_- ")
	s = strings.Join(strings.Fields(s), " ")

	if s == "" {
		if fallback != "" {
			return fallback
		}
		return "Xray VPN"
	}
	return s
}

// VLESSNode represents a parsed VLESS server configuration from a PaperVPN/Happ subscription
// or single vless:// URI. UUID and Reality short/public keys are kept in encrypted DPAPI storage.
type VLESSNode struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Server      string   `json:"server"`
	ResolvedIP  string   `json:"resolved_ip,omitempty"` // Cached IPv4 so WFP/TUN work across reboots without UDP:53
	Port        int      `json:"port"`
	UUID        string `json:"uuid"`
	Flow        string `json:"flow,omitempty"`        // e.g. xtls-rprx-vision
	Security    string `json:"security,omitempty"`    // reality, tls, none
	SNI         string `json:"sni,omitempty"`         // server_name
	Fingerprint string `json:"fingerprint,omitempty"` // chrome, firefox, safari, randomized
	PublicKey   string `json:"public_key,omitempty"`  // Reality pbk
	ShortID     string `json:"short_id,omitempty"`    // Reality sid
	Transport   string `json:"transport,omitempty"`   // tcp, grpc, ws, httpupgrade, xhttp
	Path        string `json:"path,omitempty"`        // ws / httpupgrade / xhttp path
	Host        string `json:"host,omitempty"`        // ws / httpupgrade Host header
	ServiceName string `json:"service_name,omitempty"` // grpc serviceName
	ALPN        []string `json:"alpn,omitempty"`
	NeedsXray   bool   `json:"needs_xray"`            // true for transports not natively in sing-box (e.g. xhttp)
}

// PublicSummary returns a secret-free summary safe for UI display and logs.
type PublicNode struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Server    string `json:"server"`
	Port      int    `json:"port"`
	Security  string `json:"security"`
	Transport string `json:"transport"`
	Flow      string `json:"flow,omitempty"`
	NeedsXray bool   `json:"needs_xray"`
}

// EffectiveServer returns the cached IPv4 if available, otherwise Server.
func (n VLESSNode) EffectiveServer() string {
	if n.ResolvedIP != "" {
		return n.ResolvedIP
	}
	return n.Server
}

// EffectiveSNI returns explicit SNI, falling back to Server when Server is a hostname.
func (n VLESSNode) EffectiveSNI() string {
	if n.SNI != "" {
		return n.SNI
	}
	return n.Server
}

// SafeName returns a secret-free human-readable display name guaranteed not to contain UUIDs.
func (n VLESSNode) SafeName() string {
	fb := n.ID
	if fb == "" {
		fb = "Xray VPN"
	}
	return SanitizeNodeName(n.Name, n.UUID, fb)
}

func (n VLESSNode) Public() PublicNode {
	return PublicNode{
		ID:        n.ID,
		Name:      n.SafeName(),
		Server:    n.Server,
		Port:      n.Port,
		Security:  n.Security,
		Transport: n.Transport,
		Flow:      n.Flow,
		NeedsXray: n.NeedsXray,
	}
}

// FetchOrParse accepts either:
//   - a single `vless://...` URI (or newline-separated list of `vless://...` URIs), OR
//   - an HTTPS subscription URL (e.g. PaperVPN / Happ subscription `https://...#PaperVPN`).
//
// An optional custom DialContext can be provided (for example, to fetch through the SOCKS5 relay).
func FetchOrParse(ctx context.Context, raw string, transport *http.Transport) ([]VLESSNode, error) {
	s := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if s == "" {
		return nil, fmt.Errorf("empty VLESS URI or subscription URL")
	}

	if strings.HasPrefix(strings.ToLower(s), "vless://") {
		return ParsePayload([]byte(s))
	}
	if strings.HasPrefix(strings.ToLower(s), "https://") || strings.HasPrefix(strings.ToLower(s), "http://") {
		body, err := fetchSubscription(ctx, s, transport)
		if err != nil {
			return nil, err
		}
		return ParsePayload(body)
	}
	// Fallback: user may have pasted raw base64 subscription content directly.
	return ParsePayload([]byte(s))
}

func fetchSubscription(ctx context.Context, subURL string, transport *http.Transport) ([]byte, error) {
	// Strip URL fragment (#PaperVPN) before HTTP GET.
	u, err := url.Parse(subURL)
	if err != nil {
		return nil, fmt.Errorf("invalid subscription URL: %w", err)
	}
	u.Fragment = ""

	client := &http.Client{Timeout: 15 * time.Second}
	if transport != nil {
		client.Transport = transport
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	// Happ / v2rayN compatible User-Agent returns standard vless:// list (base64 or plain).
	req.Header.Set("User-Agent", "Happ/2.0 (Windows; BubbleDouble)")
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("read subscription body: %w", err)
	}
	return data, nil
}

// ParsePayload decodes subscription responses in any of the common formats:
//  1. Plain newline-separated `vless://...` URIs
//  2. Base64-encoded newline-separated `vless://...` URIs (standard Happ/v2rayN/PaperVPN format)
//  3. sing-box JSON (`{"outbounds": [{"type": "vless", ...}]}`)
func ParsePayload(raw []byte) ([]VLESSNode, error) {
	text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
	if text == "" {
		return nil, fmt.Errorf("empty subscription payload")
	}

	// Format 3: sing-box or xray JSON config.
	if strings.HasPrefix(text, "{") {
		if nodes, err := parseSingBoxJSON([]byte(text)); err == nil && len(nodes) > 0 {
			return nodes, nil
		}
		if nodes, err := parseXrayJSON([]byte(text)); err == nil && len(nodes) > 0 {
			return nodes, nil
		}
	}

	// Format 1: plain text containing vless:// lines.
	if !strings.Contains(text, "vless://") {
		if decoded, err := decodeFlexibleBase64(text); err == nil {
			text = strings.TrimSpace(strings.TrimPrefix(string(decoded), "\uFEFF"))
		}
	}

	var nodes []VLESSNode
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToLower(line), "vless://") {
			continue
		}
		node, err := ParseVLESSURI(line, len(nodes)+1)
		if err != nil {
			continue
		}
		nodes = append(nodes, node)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("no valid vless:// nodes found in subscription payload")
	}
	return nodes, nil
}

// ParseVLESSURI parses a single standard VLESS URI:
// vless://<uuid>@<host>:<port>?security=reality&encryption=none&pbk=...&fp=chrome&type=tcp&flow=xtls-rprx-vision&sni=...&sid=...#Name
func ParseVLESSURI(raw string, index int) (VLESSNode, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return VLESSNode{}, fmt.Errorf("parse vless URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return VLESSNode{}, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	uuid := ""
	if u.User != nil {
		uuid = strings.TrimSpace(u.User.Username())
	}
	if uuid == "" {
		return VLESSNode{}, fmt.Errorf("missing VLESS UUID")
	}
	host := strings.TrimSpace(u.Hostname())
	portStr := u.Port()
	if host == "" || portStr == "" {
		return VLESSNode{}, fmt.Errorf("missing host or port in VLESS URI")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return VLESSNode{}, fmt.Errorf("invalid port %q", portStr)
	}

	q := u.Query()
	transport := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if transport == "" {
		transport = "tcp"
	}
	security := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if security == "" {
		security = "none"
	}
	fallbackName := fmt.Sprintf("VLESS-%d (%s)", index, host)
	name := SanitizeNodeName(u.Fragment, uuid, fallbackName)

	var alpn []string
	if rawALPN := strings.TrimSpace(q.Get("alpn")); rawALPN != "" {
		for _, a := range strings.Split(rawALPN, ",") {
			if a = strings.TrimSpace(a); a != "" {
				alpn = append(alpn, a)
			}
		}
	}

	serviceName := q.Get("serviceName")
	if serviceName == "" {
		serviceName = q.Get("service_name")
	}

	needsXray := transport == "xhttp" || transport == "splithttp" || transport == "kcp"

	return VLESSNode{
		ID:          fmt.Sprintf("vless-%d", index),
		Name:        name,
		Server:      host,
		Port:        port,
		UUID:        uuid,
		Flow:        strings.TrimSpace(q.Get("flow")),
		Security:    security,
		SNI:         strings.TrimSpace(q.Get("sni")),
		Fingerprint: strings.TrimSpace(q.Get("fp")),
		PublicKey:   strings.TrimSpace(q.Get("pbk")),
		ShortID:     strings.TrimSpace(q.Get("sid")),
		Transport:   transport,
		Path:        strings.TrimSpace(q.Get("path")),
		Host:        strings.TrimSpace(q.Get("host")),
		ServiceName: strings.TrimSpace(serviceName),
		ALPN:        alpn,
		NeedsXray:   needsXray,
	}, nil
}

func parseSingBoxJSON(raw []byte) ([]VLESSNode, error) {
	var doc struct {
		Outbounds []struct {
			Type       string `json:"type"`
			Tag        string `json:"tag"`
			Server     string `json:"server"`
			ServerPort int    `json:"server_port"`
			UUID       string `json:"uuid"`
			Flow       string `json:"flow"`
			TLS        *struct {
				Enabled    bool     `json:"enabled"`
				ServerName string   `json:"server_name"`
				ALPN       []string `json:"alpn"`
				UTLS       *struct {
					Fingerprint string `json:"fingerprint"`
				} `json:"utls"`
				Reality *struct {
					Enabled   bool   `json:"enabled"`
					PublicKey string `json:"public_key"`
					ShortID   string `json:"short_id"`
				} `json:"reality"`
			} `json:"tls"`
			Transport *struct {
				Type        string            `json:"type"`
				Path        string            `json:"path"`
				ServiceName string            `json:"service_name"`
				Headers     map[string]string `json:"headers"`
				Host        string            `json:"host"`
			} `json:"transport"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var nodes []VLESSNode
	for _, ob := range doc.Outbounds {
		if !strings.EqualFold(ob.Type, "vless") || ob.Server == "" || ob.UUID == "" {
			continue
		}
		n := VLESSNode{
			ID:        fmt.Sprintf("vless-%d", len(nodes)+1),
			Name:      SanitizeNodeName(ob.Tag, ob.UUID, ob.Server),
			Server:    ob.Server,
			Port:      ob.ServerPort,
			UUID:      ob.UUID,
			Flow:      ob.Flow,
			Security:  "none",
			Transport: "tcp",
		}
		if ob.TLS != nil && ob.TLS.Enabled {
			n.Security = "tls"
			n.SNI = ob.TLS.ServerName
			n.ALPN = ob.TLS.ALPN
			if ob.TLS.UTLS != nil {
				n.Fingerprint = ob.TLS.UTLS.Fingerprint
			}
			if ob.TLS.Reality != nil && ob.TLS.Reality.Enabled {
				n.Security = "reality"
				n.PublicKey = ob.TLS.Reality.PublicKey
				n.ShortID = ob.TLS.Reality.ShortID
			}
		}
		if ob.Transport != nil && ob.Transport.Type != "" {
			n.Transport = strings.ToLower(ob.Transport.Type)
			n.Path = ob.Transport.Path
			n.ServiceName = ob.Transport.ServiceName
			n.Host = ob.Transport.Host
			if n.Host == "" && ob.Transport.Headers != nil {
				n.Host = ob.Transport.Headers["Host"]
			}
		}
		n.NeedsXray = n.Transport == "xhttp" || n.Transport == "splithttp"
		nodes = append(nodes, n)
	}
	return nodes, nil
}

func parseXrayJSON(raw []byte) ([]VLESSNode, error) {
	var doc struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Settings struct {
				Vnext []struct {
					Address string `json:"address"`
					Port    int    `json:"port"`
					Users   []struct {
						ID   string `json:"id"`
						Flow string `json:"flow"`
					} `json:"users"`
				} `json:"vnext"`
			} `json:"settings"`
			StreamSettings struct {
				Network         string `json:"network"`
				Security        string `json:"security"`
				RealitySettings *struct {
					ServerName  string `json:"serverName"`
					Fingerprint string `json:"fingerprint"`
					PublicKey   string `json:"publicKey"`
					ShortID     string `json:"shortId"`
				} `json:"realitySettings"`
				TLSSettings *struct {
					ServerName string   `json:"serverName"`
					ALPN       []string `json:"alpn"`
				} `json:"tlsSettings"`
				WSSettings *struct {
					Path    string            `json:"path"`
					Headers map[string]string `json:"headers"`
				} `json:"wsSettings"`
				GRPCSettings *struct {
					ServiceName string `json:"serviceName"`
				} `json:"grpcSettings"`
				XHTTPSettings *struct {
					Path string `json:"path"`
					Host string `json:"host"`
				} `json:"xhttpSettings"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var nodes []VLESSNode
	for _, ob := range doc.Outbounds {
		if !strings.EqualFold(ob.Protocol, "vless") || len(ob.Settings.Vnext) == 0 {
			continue
		}
		v := ob.Settings.Vnext[0]
		if v.Address == "" || len(v.Users) == 0 || v.Users[0].ID == "" {
			continue
		}
		tr := strings.ToLower(ob.StreamSettings.Network)
		if tr == "" {
			tr = "tcp"
		}
		sec := strings.ToLower(ob.StreamSettings.Security)
		if sec == "" {
			sec = "none"
		}
		n := VLESSNode{
			ID:        fmt.Sprintf("vless-%d", len(nodes)+1),
			Name:      SanitizeNodeName(ob.Tag, v.Users[0].ID, v.Address),
			Server:    v.Address,
			Port:      v.Port,
			UUID:      v.Users[0].ID,
			Flow:      v.Users[0].Flow,
			Security:  sec,
			Transport: tr,
			NeedsXray: tr == "xhttp" || tr == "splithttp",
		}
		if ob.StreamSettings.RealitySettings != nil {
			n.SNI = ob.StreamSettings.RealitySettings.ServerName
			n.Fingerprint = ob.StreamSettings.RealitySettings.Fingerprint
			n.PublicKey = ob.StreamSettings.RealitySettings.PublicKey
			n.ShortID = ob.StreamSettings.RealitySettings.ShortID
		} else if ob.StreamSettings.TLSSettings != nil {
			n.SNI = ob.StreamSettings.TLSSettings.ServerName
			n.ALPN = ob.StreamSettings.TLSSettings.ALPN
		}
		if ob.StreamSettings.WSSettings != nil {
			n.Path = ob.StreamSettings.WSSettings.Path
			if ob.StreamSettings.WSSettings.Headers != nil {
				n.Host = ob.StreamSettings.WSSettings.Headers["Host"]
			}
		}
		if ob.StreamSettings.GRPCSettings != nil {
			n.ServiceName = ob.StreamSettings.GRPCSettings.ServiceName
		}
		if ob.StreamSettings.XHTTPSettings != nil {
			n.Path = ob.StreamSettings.XHTTPSettings.Path
			n.Host = ob.StreamSettings.XHTTPSettings.Host
		}
		nodes = append(nodes, n)
	}
	return nodes, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	clean := strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(s)
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(clean); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("not valid base64")
}
