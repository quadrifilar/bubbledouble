//go:build windows

package bridge

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/bubbledouble/bubbledouble/pkg/api"
	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpForwardTable = modIPHlpAPI.NewProc("GetIpForwardTable")
)

const ipUnicastIF = 31 // Windows ws2ipdef.h IP_UNICAST_IF

type mibIPForwardRow struct {
	dest      uint32
	mask      uint32
	policy    uint32
	nextHop   uint32
	ifIndex   uint32
	typ       uint32
	proto     uint32
	age       uint32
	nextHopAS uint32
	metric1   uint32
	metric2   uint32
	metric3   uint32
	metric4   uint32
	metric5   uint32
}

// dialUpstreamTCP dials addr, optionally binding the socket to the physical non-TUN interface
// (via LocalAddr + IP_UNICAST_IF) so connections to the upstream SOCKS5 proxy never loop into BubbleDoubleTUN.
func dialUpstreamTCP(ctx context.Context, addr string, timeout time.Duration, bypassTUN bool) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}

	if bypassTUN {
		// Never bind loopback dials to a physical NIC.
		if host, _, err := net.SplitHostPort(addr); err == nil {
			if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
				if ifIndex, srcIP, ok := findPhysicalIPv4Interface(); ok {
					dialer.LocalAddr = &net.TCPAddr{IP: srcIP, Port: 0}
					dialer.Control = func(network, address string, c syscall.RawConn) error {
						var sockErr error
						if ctrlErr := c.Control(func(fd uintptr) {
							// Windows IP_UNICAST_IF expects the 4-byte interface index in network byte order.
							var be [4]byte
							binary.BigEndian.PutUint32(be[:], ifIndex)
							optVal := int(binary.LittleEndian.Uint32(be[:]))
							sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIF, optVal)
						}); ctrlErr != nil {
							return ctrlErr
						}
						return sockErr
					}
				}
			}
		}
	}

	return dialer.DialContext(ctx, "tcp", addr)
}

func findPhysicalIPv4Interface() (uint32, net.IP, bool) {
	tunIdx := -1
	if tunIf, err := net.InterfaceByName(api.TunInterface); err == nil {
		tunIdx = tunIf.Index
	}

	// 1. Prefer the lowest-metric IPv4 default route (0.0.0.0/0) NOT belonging to BubbleDoubleTUN.
	if idx, ok := findDefaultNonTunIfIndex(tunIdx); ok {
		if ip := firstNonLinkLocalIPv4(idx); ip != nil {
			return uint32(idx), ip, true
		}
	}

	// 2. Fallback: first UP, non-loopback, non-TUN interface with an IPv4 address.
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0, nil, false
	}
	for _, iface := range ifaces {
		if iface.Index == tunIdx || strings.EqualFold(iface.Name, api.TunInterface) {
			continue
		}
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if ip := firstNonLinkLocalIPv4(iface.Index); ip != nil {
			return uint32(iface.Index), ip, true
		}
	}
	return 0, nil, false
}

func findDefaultNonTunIfIndex(tunIdx int) (int, bool) {
	var size uint32
	procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if size < 4 {
		return 0, false
	}
	buf := make([]byte, size)
	r1, _, _ := procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r1 != 0 {
		return 0, false
	}
	numEntries := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := uint32(unsafe.Sizeof(mibIPForwardRow{}))
	if uint32(len(buf)) < 4+numEntries*rowSize {
		return 0, false
	}

	bestIdx := -1
	var bestMetric uint32 = 0xFFFFFFFF
	for i := uint32(0); i < numEntries; i++ {
		row := (*mibIPForwardRow)(unsafe.Pointer(&buf[4+i*rowSize]))
		if row.dest != 0 || row.mask != 0 {
			continue
		}
		if int(row.ifIndex) == tunIdx {
			continue
		}
		if iface, err := net.InterfaceByIndex(int(row.ifIndex)); err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if row.metric1 < bestMetric {
			bestMetric = row.metric1
			bestIdx = int(row.ifIndex)
		}
	}
	if bestIdx < 0 {
		return 0, false
	}
	return bestIdx, true
}

func firstNonLinkLocalIPv4(ifIndex int) net.IP {
	iface, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return nil
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
			continue
		}
		return ip4
	}
	return nil
}
