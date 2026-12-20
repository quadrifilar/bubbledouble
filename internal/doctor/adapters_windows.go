//go:build windows

package doctor

import (
	"net"
	"strings"

	"github.com/bubbledouble/bubbledouble/pkg/api"
)

var conflictingKeywords = []string{
	"happ",
	"tailscale",
	"wireguard",
	"clash",
	"nekoray",
	"v2ray",
	"xray",
	"wintun",
	"utun",
	"sing-tun",
}

func detectConflictingAdapters() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var found []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if strings.EqualFold(iface.Name, api.TunInterface) {
			continue
		}
		lower := strings.ToLower(iface.Name)
		for _, kw := range conflictingKeywords {
			if strings.Contains(lower, kw) {
				found = append(found, iface.Name)
				break
			}
		}
	}
	return found
}
