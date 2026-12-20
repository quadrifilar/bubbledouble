//go:build windows

package service

import (
	"encoding/binary"
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIPHlpAPI.NewProc("GetExtendedTcpTable")
)

const (
	afInet                  = 2
	tcpTableBasicConnection = 0
	mibTCPStateEstab        = 5
	rdpPort                 = 3389
)

type mibTCPRow struct {
	state      uint32
	localAddr  uint32
	localPort  uint32
	remoteAddr uint32
	remotePort uint32
}

// detectActiveRDPClientCIDRs inspects active ESTABLISHED TCP sessions on local port 3389
// and returns their remote IPv4 addresses as /32 CIDRs so RDP survives TUN + WFP activation.
func detectActiveRDPClientCIDRs() []string {
	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableBasicConnection, 0)
	if size < 4 {
		return nil
	}
	buf := make([]byte, size)
	r1, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableBasicConnection,
		0,
	)
	if r1 != 0 {
		return nil
	}
	numEntries := binary.LittleEndian.Uint32(buf[0:4])
	rowSize := uint32(unsafe.Sizeof(mibTCPRow{}))
	if uint32(len(buf)) < 4+numEntries*rowSize {
		return nil
	}

	seen := make(map[string]bool)
	var out []string
	for i := uint32(0); i < numEntries; i++ {
		offset := 4 + i*rowSize
		row := (*mibTCPRow)(unsafe.Pointer(&buf[offset]))
		if row.state != mibTCPStateEstab {
			continue
		}
		lPort := ntohs(uint16(row.localPort))
		if lPort != rdpPort {
			continue
		}
		var ipBytes [4]byte
		binary.LittleEndian.PutUint32(ipBytes[:], row.remoteAddr)
		ip := net.IPv4(ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3])
		if ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		cidr := ip.String() + "/32"
		if !seen[cidr] {
			seen[cidr] = true
			out = append(out, cidr)
		}
	}
	return out
}

func ntohs(v uint16) uint16 {
	return (v&0x00FF)<<8 | (v&0xFF00)>>8
}
