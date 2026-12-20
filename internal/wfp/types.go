package wfp

import "net"

// Policy describes the exact set of allowed egress paths inside the BubbleDouble WFP sublayer.
// Everything not explicitly permitted is blocked by default-deny filters (both runtime persistent
// and boot-time).
type Policy struct {
	ServiceExePath    string   // Full path to bubbled-svc.exe (allowed to reach ProxyIP:ProxyPort)
	SingBoxExePath    string   // Full path to sing-box.exe (only allowed egress if AllowSingBoxDirect)
	ProxyIP            net.IP   // Resolved IPv4 of purchased SOCKS5 proxy
	ProxyPort          uint16   // Port of purchased SOCKS5 proxy
	ExtraProxyIP       net.IP   // Temporary probe IPv4 allowed for bubbled-svc.exe during test-proxy/set-proxy
	ExtraProxyPort     uint16   // Temporary probe port allowed during test-proxy/set-proxy
	TunLUID           uint64   // Wintun interface LUID (0 if TUN not yet up)
	AllowLAN          bool     // Allow RFC1918 + DHCP on physical interfaces
	AllowSingBoxDirect bool    // True ONLY when user configured direct exceptions
	BlockIPv6         bool     // Block all non-loopback IPv6 egress
	BlockPlainDNS     bool     // Block UDP/TCP 53 on non-TUN interfaces

	// Phase 2 optional VLESS endpoint (unused in MVP when nil)
	VLESSEndpointExe string
	VLESSIP          net.IP
	VLESSPort        uint16

	// Lab / VPS testing ONLY: permit RDP (local port 3389) and explicit admin CIDRs in WFP
	// (including BOOTTIME) so remote RDP sessions are not dropped.
	AllowRDP      bool
	AllowRDPCIDRs []string
}

// Status reports the live state of the BubbleDouble WFP sublayer.
type Status struct {
	Active      bool
	FilterCount int
}
