package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/bubbledouble/bubbledouble/pkg/api"
)

// ClashClient queries sing-box's local Clash API for live routing state (truthful routing diagnostics).
type ClashClient struct {
	baseURL string
	secret  string
	http    *http.Client
}

func NewClashClient(addr, secret string) *ClashClient {
	return &ClashClient{
		baseURL: "http://" + addr,
		secret:  secret,
		http:    &http.Client{Timeout: 3 * time.Second},
	}
}

type clashConnectionsResp struct {
	Connections []struct {
		ID       string   `json:"id"`
		Upload   int64    `json:"upload"`
		Download int64    `json:"download"`
		Chains   []string `json:"chains"`
		Rule     string   `json:"rule"`
		Metadata struct {
			Network         string `json:"network"`
			Host            string `json:"host"`
			DestinationIP   string `json:"destinationIP"`
			DestinationPort string `json:"destinationPort"`
			Process         string `json:"process"`
			ProcessPath     string `json:"processPath"`
		} `json:"metadata"`
	} `json:"connections"`
}

// Connections returns active connections routed by sing-box.
func (c *ClashClient) Connections(ctx context.Context) ([]api.ConnectionInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/connections", nil)
	if err != nil {
		return nil, err
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("clash api /connections: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("clash api /connections status %d", resp.StatusCode)
	}

	var raw clashConnectionsResp
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode clash connections: %w", err)
	}

	out := make([]api.ConnectionInfo, 0, len(raw.Connections))
	for _, item := range raw.Connections {
		out = append(out, api.ConnectionInfo{
			ID:          item.ID,
			Process:     item.Metadata.Process,
			ProcessPath: item.Metadata.ProcessPath,
			Network:     item.Metadata.Network,
			Host:        item.Metadata.Host,
			DestIP:      item.Metadata.DestinationIP,
			DestPort:    item.Metadata.DestinationPort,
			Chains:      item.Chains,
			Rule:        item.Rule,
			Upload:      item.Upload,
			Download:    item.Download,
		})
	}
	return out, nil
}
