package singbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bubbledouble/bubbledouble/internal/secrets"
	"github.com/bubbledouble/bubbledouble/internal/subscription"
)

// WriteXrayConfig generates a minimal xray-core config listening on 127.0.0.1:10808 (SOCKS5)
// for VLESS nodes whose transport (e.g. xhttp/splithttp) requires xray.exe fallback (Variant B).
func WriteXrayConfig(dataDir string, n subscription.VLESSNode) (string, error) {
	stream := map[string]any{
		"network":  n.Transport,
		"security": n.Security,
	}
	if n.Security == "reality" {
		fp := n.Fingerprint
		if fp == "" {
			fp = "chrome"
		}
		stream["realitySettings"] = map[string]any{
			"serverName":  n.SNI,
			"fingerprint": fp,
			"publicKey":   n.PublicKey,
			"shortId":     n.ShortID,
		}
	} else if n.Security == "tls" {
		stream["tlsSettings"] = map[string]any{
			"serverName": n.SNI,
			"alpn":       n.ALPN,
		}
	}
	if n.Transport == "xhttp" || n.Transport == "splithttp" {
		stream["network"] = "xhttp"
		stream["xhttpSettings"] = map[string]any{
			"path": n.Path,
			"host": n.Host,
		}
	}

	user := map[string]any{
		"id":         n.UUID,
		"encryption": "none",
	}
	if n.Flow != "" {
		user["flow"] = n.Flow
	}

	doc := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
			"error":    filepath.Join(dataDir, "logs", "xray.log"),
		},
		"inbounds": []map[string]any{
			{
				"tag":      "socks-in",
				"listen":   "127.0.0.1",
				"port":     XrayLocalSocksPort,
				"protocol": "socks",
				"settings": map[string]any{"udp": true},
			},
		},
		"outbounds": []map[string]any{
			{
				"tag":      "vless-out",
				"protocol": "vless",
				"settings": map[string]any{
					"vnext": []map[string]any{
						{
							"address": n.Server,
							"port":    n.Port,
							"users":   []map[string]any{user},
						},
					},
				},
				"streamSettings": stream,
			},
		},
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal xray config: %w", err)
	}
	runtimeDir := filepath.Join(dataDir, "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		return "", err
	}
	if err := secrets.RestrictDirACL(runtimeDir); err != nil {
		return "", fmt.Errorf("set runtime dir ACL: %w", err)
	}
	target := filepath.Join(runtimeDir, "xray.json")
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return "", err
	}
	if err := secrets.RestrictFileACL(tmp); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("set xray config ACL: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	_ = secrets.RestrictFileACL(target)
	return target, nil
}
