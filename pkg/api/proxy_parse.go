package api

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ProxyCredentials holds upstream SOCKS5 proxy details.
// NEVER marshal this into config.json or print Password to logs.
type ProxyCredentials struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// Address returns host:port.
func (p ProxyCredentials) Address() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

// Redacted returns a log-safe string without password.
func (p ProxyCredentials) Redacted() string {
	if p.Host == "" {
		return "<unconfigured>"
	}
	if p.Username != "" {
		return fmt.Sprintf("%s:***@%s:%d", p.Username, p.Host, p.Port)
	}
	return fmt.Sprintf("%s:%d", p.Host, p.Port)
}

// Validate checks basic sanity and RFC 1929 byte length limits (255 bytes).
func (p ProxyCredentials) Validate() error {
	if strings.TrimSpace(p.Host) == "" {
		return fmt.Errorf("proxy host is empty")
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("proxy port %d out of range (1..65535)", p.Port)
	}
	if len([]byte(p.Username)) > 255 {
		return fmt.Errorf("proxy username exceeds 255 bytes")
	}
	if len([]byte(p.Password)) > 255 {
		return fmt.Errorf("proxy password exceeds 255 bytes")
	}
	return nil
}

// ParseProxyString parses strings of the form:
//   - [socks5://]user:pass@host:port
//   - [socks5://]host:port
//
// Uses LastIndex("@") so passwords containing "@" work seamlessly (lesson from bubble.zip).
func ParseProxyString(raw string) (ProxyCredentials, error) {
	s := strings.TrimSpace(raw)
	// Strip UTF-8 BOM if pasted from a Windows file (lesson from 03b-gabli-windows.md #10).
	s = strings.TrimPrefix(s, "\uFEFF")
	for _, prefix := range []string{"socks5://", "socks5h://", "http://", "https://"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			s = s[len(prefix):]
			break
		}
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return ProxyCredentials{}, fmt.Errorf("empty proxy string")
	}

	var user, pass, hostport string
	if idx := strings.LastIndex(s, "@"); idx != -1 {
		userinfo := s[:idx]
		hostport = s[idx+1:]
		colon := strings.Index(userinfo, ":")
		if colon == -1 {
			user = userinfo
		} else {
			user = userinfo[:colon]
			pass = userinfo[colon+1:]
		}
	} else {
		hostport = s
	}

	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return ProxyCredentials{}, fmt.Errorf("invalid host:port %q: %w", hostport, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return ProxyCredentials{}, fmt.Errorf("invalid port %q: %w", portStr, err)
	}

	creds := ProxyCredentials{
		Host:     strings.TrimSpace(host),
		Port:     port,
		Username: user,
		Password: pass,
	}
	if err := creds.Validate(); err != nil {
		return ProxyCredentials{}, err
	}
	return creds, nil
}
