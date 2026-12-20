//go:build windows

package wfp

import (
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modFWPUClnt                   = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0           = modFWPUClnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = modFWPUClnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0     = modFWPUClnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0    = modFWPUClnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0     = modFWPUClnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0          = modFWPUClnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderDeleteByKey0  = modFWPUClnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0          = modFWPUClnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerGetByKey0     = modFWPUClnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmSubLayerDeleteByKey0  = modFWPUClnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0            = modFWPUClnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0     = modFWPUClnt.NewProc("FwpmFilterDeleteById0")
	procFwpmFilterDeleteByKey0    = modFWPUClnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmFilterCreateEnumHnd0  = modFWPUClnt.NewProc("FwpmFilterCreateEnumHandle0")
	procFwpmFilterEnum0           = modFWPUClnt.NewProc("FwpmFilterEnum0")
	procFwpmFilterDestroyEnumHnd0 = modFWPUClnt.NewProc("FwpmFilterDestroyEnumHandle0")
	procFwpmGetAppIdFromFileName0 = modFWPUClnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0           = modFWPUClnt.NewProc("FwpmFreeMemory0")
)

const (
	rpcCAuthnDefault = 0xFFFFFFFF

	fwpmProviderFlagPersistent = 0x00000001
	fwpmSubLayerFlagPersistent = 0x00000001
	fwpmFilterFlagPersistent   = 0x00000001
	fwpmFilterFlagBoottime     = 0x00000002

	fwpActionBlock  = 0x00001001
	fwpActionPermit = 0x00001002

	fwpUint8        = 1
	fwpUint16       = 2
	fwpUint32       = 3
	fwpUint64       = 4
	fwpByteBlobType = 12
	fwpV4AddrMask   = 0x100

	fwpMatchEqual        = 0
	fwpMatchFlagsAllSet  = 6
	fwpMatchNotEqual     = 10

	fwpConditionFlagIsLoopback = 0x00000001

	fwpEFilterNotFound   = 0x80320003
	fwpEProviderNotFound = 0x80320005
	fwpESubLayerNotFound = 0x80320007
	fwpENotFound         = 0x80320008
	fwpEAlreadyExists    = 0x80320009

	ipProtoTCP = 6
	ipProtoUDP = 17
)

// Fixed GUIDs identifying BubbleDouble's dedicated WFP provider and sublayer.
var (
	providerGUID = windows.GUID{Data1: 0x9c4b2f10, Data2: 0x7e31, Data3: 0x4a55, Data4: [8]byte{0xb1, 0x09, 0x3e, 0x88, 0x22, 0x41, 0x70, 0x01}}
	sublayerGUID = windows.GUID{Data1: 0x9c4b2f11, Data2: 0x7e31, Data3: 0x4a55, Data4: [8]byte{0xb1, 0x09, 0x3e, 0x88, 0x22, 0x41, 0x70, 0x02}}

	// Standard Windows SDK WFP layer & condition GUIDs.
	layerALEAuthConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerALEAuthConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}

	condALEAppID          = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	condIPRemoteAddress   = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	condIPLocalPort       = windows.GUID{Data1: 0x0c1ba1af, Data2: 0x5765, Data3: 0x453f, Data4: [8]byte{0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b}}
	condIPRemotePort      = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	condIPProtocol        = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7}}
	condIPLocalInterface  = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	condFlags             = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
)

type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpByteBlob struct {
	size uint32
	_    uint32
	data *byte
}

type fwpmProvider0 struct {
	providerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	_            uint32
	providerData fwpByteBlob
	serviceName  *uint16
}

type fwpmSubLayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	_            uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
	_            [6]byte
}

type fwpValue0 struct {
	typ   uint32
	_     uint32
	value uint64
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	_              uint32
	conditionValue fwpValue0
}

type fwpmAction0 struct {
	typ        uint32
	filterType windows.GUID
}

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	_                   uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	_                   uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	_                   uint32
	rawContext          [2]uint64 // union { UINT64 rawContext; GUID providerContextKey; } (16 bytes)
	reserved            *windows.GUID
	filterId            uint64
	effectiveWeight     fwpValue0
}

type fwpV4AddrAndMask struct {
	addr uint32
	mask uint32
}

func isNotFound(code uintptr) bool {
	switch code {
	case fwpEFilterNotFound, fwpEProviderNotFound, fwpESubLayerNotFound, fwpENotFound:
		return true
	default:
		return false
	}
}

// Manager controls BubbleDouble's dedicated WFP sublayer atomically.
type Manager struct{}

func NewManager() *Manager {
	return &Manager{}
}

func openEngine() (uintptr, error) {
	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		rpcCAuthnDefault,
		0,
		0,
		uintptr(unsafe.Pointer(&engine)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("FwpmEngineOpen0 failed: 0x%x", r1)
	}
	return engine, nil
}

func closeEngine(engine uintptr) {
	if engine != 0 {
		procFwpmEngineClose0.Call(engine)
	}
}

// Apply atomically replaces all filters in BubbleDouble's sublayer with the given Policy.
// Installs both BOOTTIME default-deny filters (active during Windows boot before services start)
// and PERSISTENT runtime filters.
func (m *Manager) Apply(p Policy) error {
	engine, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(engine)

	if r1, _, _ := procFwpmTransactionBegin0.Call(engine, 0); r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0: 0x%x", r1)
	}
	committed := false
	defer func() {
		if !committed {
			procFwpmTransactionAbort0.Call(engine)
		}
	}()

	if err := ensureProviderAndSublayer(engine); err != nil {
		return err
	}
	if err := deleteOwnFilters(engine); err != nil {
		return err
	}

	// Keep allocations alive until transaction commit.
	var keepAlive []any

	// 1. BOOTTIME default-deny filters (close boot window before BubbleDoubleSvc starts).
	if err := addFilter(engine, "BubbleDouble Boot Block IPv4", layerALEAuthConnectV4, fwpmFilterFlagBoottime, fwpActionBlock, 1, nil); err != nil {
		return err
	}
	if err := addFilter(engine, "BubbleDouble Boot Block IPv6", layerALEAuthConnectV6, fwpmFilterFlagBoottime, fwpActionBlock, 1, nil); err != nil {
		return err
	}
	// Allow loopback during boot so Windows services can initialize cleanly.
	loopCond := []fwpmFilterCondition0{{
		fieldKey:       condFlags,
		matchType:      fwpMatchFlagsAllSet,
		conditionValue: fwpValue0{typ: fwpUint32, value: fwpConditionFlagIsLoopback},
	}}
	if err := addFilter(engine, "BubbleDouble Boot Allow Loopback v4", layerALEAuthConnectV4, fwpmFilterFlagBoottime, fwpActionPermit, 15, loopCond); err != nil {
		return err
	}
	if err := addFilter(engine, "BubbleDouble Boot Allow Loopback v6", layerALEAuthConnectV6, fwpmFilterFlagBoottime, fwpActionPermit, 15, loopCond); err != nil {
		return err
	}

	// 2. PERSISTENT runtime default-deny filters (weight 1).
	if err := addFilter(engine, "BubbleDouble Default Deny IPv4", layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionBlock, 1, nil); err != nil {
		return err
	}
	if err := addFilter(engine, "BubbleDouble Default Deny IPv6", layerALEAuthConnectV6, fwpmFilterFlagPersistent, fwpActionBlock, 1, nil); err != nil {
		return err
	}

	// 3. PERMIT loopback (weight 15).
	if err := addFilter(engine, "BubbleDouble Allow Loopback v4", layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 15, loopCond); err != nil {
		return err
	}
	if err := addFilter(engine, "BubbleDouble Allow Loopback v6", layerALEAuthConnectV6, fwpmFilterFlagPersistent, fwpActionPermit, 15, loopCond); err != nil {
		return err
	}

	// 3b. Optional lab/VPS RDP preservation (both BOOTTIME and PERSISTENT, weight 14).
	if p.AllowRDP {
		rdpPortCond := []fwpmFilterCondition0{{
			fieldKey:       condIPLocalPort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint16, value: 3389},
		}}
		if err := addFilter(engine, "BubbleDouble Test Allow RDP Boot", layerALEAuthConnectV4, fwpmFilterFlagBoottime, fwpActionPermit, 14, rdpPortCond); err != nil {
			return err
		}
		if err := addFilter(engine, "BubbleDouble Test Allow RDP", layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 14, rdpPortCond); err != nil {
			return err
		}
		for _, cidr := range p.AllowRDPCIDRs {
			_, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				if ip := net.ParseIP(cidr); ip != nil && ip.To4() != nil {
					ipNet = &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}
				} else {
					continue
				}
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			am := &fwpV4AddrAndMask{
				addr: binary.BigEndian.Uint32(ip4),
				mask: binary.BigEndian.Uint32(ipNet.Mask),
			}
			keepAlive = append(keepAlive, am)
			c := []fwpmFilterCondition0{{
				fieldKey:       condIPRemoteAddress,
				matchType:      fwpMatchEqual,
				conditionValue: fwpValue0{typ: fwpV4AddrMask, value: uint64(uintptr(unsafe.Pointer(am)))},
			}}
			if err := addFilter(engine, "BubbleDouble Test Allow RDP CIDR Boot "+cidr, layerALEAuthConnectV4, fwpmFilterFlagBoottime, fwpActionPermit, 14, c); err != nil {
				return err
			}
			if err := addFilter(engine, "BubbleDouble Test Allow RDP CIDR "+cidr, layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 14, c); err != nil {
				return err
			}
		}
	}

	// 4. PERMIT Wintun interface egress by LUID (weight 14).
	if p.TunLUID != 0 {
		luid := p.TunLUID
		keepAlive = append(keepAlive, &luid)
		tunCond := []fwpmFilterCondition0{{
			fieldKey:       condIPLocalInterface,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint64, value: uint64(uintptr(unsafe.Pointer(&luid)))},
		}}
		if err := addFilter(engine, "BubbleDouble Allow Wintun v4", layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 14, tunCond); err != nil {
			return err
		}
		if !p.BlockIPv6 {
			if err := addFilter(engine, "BubbleDouble Allow Wintun v6", layerALEAuthConnectV6, fwpmFilterFlagPersistent, fwpActionPermit, 14, tunCond); err != nil {
				return err
			}
		}
	}

	// 5. Explicit BLOCK for plain DNS (port 53) on non-TUN interfaces (weight 13).
	if p.BlockPlainDNS {
		dnsCond := []fwpmFilterCondition0{{
			fieldKey:       condIPRemotePort,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpUint16, value: 53},
		}}
		if err := addFilter(engine, "BubbleDouble Block Plain DNS v4", layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionBlock, 13, dnsCond); err != nil {
			return err
		}
		if err := addFilter(engine, "BubbleDouble Block Plain DNS v6", layerALEAuthConnectV6, fwpmFilterFlagPersistent, fwpActionBlock, 13, dnsCond); err != nil {
			return err
		}
	}

	// 6. PERMIT bubbled-svc.exe -> <ProxyIP>:<ProxyPort> (and optional ExtraProxyIP during probe) TCP (weight 12).
	if p.ServiceExePath != "" && ((p.ProxyIP != nil && p.ProxyPort > 0) || (p.ExtraProxyIP != nil && p.ExtraProxyPort > 0)) {
		appBlob, freeApp, err := getAppIDBlob(p.ServiceExePath)
		if err != nil {
			return fmt.Errorf("get AppId for service %q: %w", p.ServiceExePath, err)
		}
		defer freeApp()

		addProxyPermit := func(label string, ip net.IP, port uint16) error {
			if ip == nil || port == 0 {
				return nil
			}
			ip4 := ip.To4()
			if ip4 == nil {
				return nil
			}
			addrMask := &fwpV4AddrAndMask{
				addr: binary.BigEndian.Uint32(ip4),
				mask: 0xFFFFFFFF,
			}
			keepAlive = append(keepAlive, addrMask)
			conds := []fwpmFilterCondition0{
				{
					fieldKey:       condALEAppID,
					matchType:      fwpMatchEqual,
					conditionValue: fwpValue0{typ: fwpByteBlobType, value: uint64(uintptr(unsafe.Pointer(appBlob)))},
				},
				{
					fieldKey:       condIPRemoteAddress,
					matchType:      fwpMatchEqual,
					conditionValue: fwpValue0{typ: fwpV4AddrMask, value: uint64(uintptr(unsafe.Pointer(addrMask)))},
				},
				{
					fieldKey:       condIPRemotePort,
					matchType:      fwpMatchEqual,
					conditionValue: fwpValue0{typ: fwpUint16, value: uint64(port)},
				},
				{
					fieldKey:       condIPProtocol,
					matchType:      fwpMatchEqual,
					conditionValue: fwpValue0{typ: fwpUint8, value: ipProtoTCP},
				},
			}
			return addFilter(engine, label, layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 12, conds)
		}

		if err := addProxyPermit("BubbleDouble Allow Service to SOCKS5 Proxy", p.ProxyIP, p.ProxyPort); err != nil {
			return err
		}
		if p.ExtraProxyIP != nil && p.ExtraProxyPort > 0 && (!p.ExtraProxyIP.Equal(p.ProxyIP) || p.ExtraProxyPort != p.ProxyPort) {
			if err := addProxyPermit("BubbleDouble Allow Service to Candidate SOCKS5 Proxy", p.ExtraProxyIP, p.ExtraProxyPort); err != nil {
				return err
			}
		}
	}

	// 7. Phase 2 optional VLESS endpoint allow rule (weight 12) for sing-box/xray AND service doctor probe.
	if p.VLESSEndpointExe != "" && p.VLESSIP != nil && p.VLESSPort > 0 {
		if ip4 := p.VLESSIP.To4(); ip4 != nil {
			addrMask := &fwpV4AddrAndMask{
				addr: binary.BigEndian.Uint32(ip4),
				mask: 0xFFFFFFFF,
			}
			keepAlive = append(keepAlive, addrMask)

			addVLESSPermit := func(label, exePath string) error {
				if exePath == "" {
					return nil
				}
				appBlob, freeApp, err := getAppIDBlob(exePath)
				if err != nil {
					return fmt.Errorf("get AppId for VLESS exe %q: %w", exePath, err)
				}
				defer freeApp()
				conds := []fwpmFilterCondition0{
					{
						fieldKey:       condALEAppID,
						matchType:      fwpMatchEqual,
						conditionValue: fwpValue0{typ: fwpByteBlobType, value: uint64(uintptr(unsafe.Pointer(appBlob)))},
					},
					{
						fieldKey:       condIPRemoteAddress,
						matchType:      fwpMatchEqual,
						conditionValue: fwpValue0{typ: fwpV4AddrMask, value: uint64(uintptr(unsafe.Pointer(addrMask)))},
					},
					{
						fieldKey:       condIPRemotePort,
						matchType:      fwpMatchEqual,
						conditionValue: fwpValue0{typ: fwpUint16, value: uint64(p.VLESSPort)},
					},
				}
				return addFilter(engine, label, layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 12, conds)
			}

			if err := addVLESSPermit("BubbleDouble Allow VLESS Endpoint", p.VLESSEndpointExe); err != nil {
				return err
			}
			if p.ServiceExePath != "" && p.ServiceExePath != p.VLESSEndpointExe {
				if err := addVLESSPermit("BubbleDouble Allow Service VLESS Probe", p.ServiceExePath); err != nil {
					return err
				}
			}
		}
	}

	// 8. Optional direct-bypass egress for sing-box.exe ONLY when user configured direct exceptions (weight 10).
	if p.AllowSingBoxDirect && p.SingBoxExePath != "" {
		sbBlob, freeSB, err := getAppIDBlob(p.SingBoxExePath)
		if err != nil {
			return fmt.Errorf("get AppId for sing-box %q: %w", p.SingBoxExePath, err)
		}
		defer freeSB()
		conds := []fwpmFilterCondition0{{
			fieldKey:       condALEAppID,
			matchType:      fwpMatchEqual,
			conditionValue: fwpValue0{typ: fwpByteBlobType, value: uint64(uintptr(unsafe.Pointer(sbBlob)))},
		}}
		if err := addFilter(engine, "BubbleDouble Allow sing-box Direct Exceptions", layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 10, conds); err != nil {
			return err
		}
	}

	// 9. Optional LAN (RFC1918) + DHCP allow rules (weight 9).
	if p.AllowLAN {
		dhcpCond := []fwpmFilterCondition0{
			{fieldKey: condIPProtocol, matchType: fwpMatchEqual, conditionValue: fwpValue0{typ: fwpUint8, value: ipProtoUDP}},
			{fieldKey: condIPRemotePort, matchType: fwpMatchEqual, conditionValue: fwpValue0{typ: fwpUint16, value: 67}},
		}
		if err := addFilter(engine, "BubbleDouble Allow DHCP", layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 9, dhcpCond); err != nil {
			return err
		}

		lanSubnets := []struct {
			name string
			cidr string
		}{
			{"LAN 10/8", "10.0.0.0/8"},
			{"LAN 172.16/12", "172.16.0.0/12"},
			{"LAN 192.168/16", "192.168.0.0/16"},
		}
		for _, sub := range lanSubnets {
			_, ipNet, err := net.ParseCIDR(sub.cidr)
			if err != nil {
				continue
			}
			am := &fwpV4AddrAndMask{
				addr: binary.BigEndian.Uint32(ipNet.IP.To4()),
				mask: binary.BigEndian.Uint32(ipNet.Mask),
			}
			keepAlive = append(keepAlive, am)
			c := []fwpmFilterCondition0{{
				fieldKey:       condIPRemoteAddress,
				matchType:      fwpMatchEqual,
				conditionValue: fwpValue0{typ: fwpV4AddrMask, value: uint64(uintptr(unsafe.Pointer(am)))},
			}}
			if err := addFilter(engine, "BubbleDouble Allow "+sub.name, layerALEAuthConnectV4, fwpmFilterFlagPersistent, fwpActionPermit, 9, c); err != nil {
				return err
			}
		}
	}

	if r1, _, _ := procFwpmTransactionCommit0.Call(engine); r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0: 0x%x", r1)
	}
	committed = true
	runtime.KeepAlive(keepAlive)
	return nil
}

// RemoveAll atomically deletes all BubbleDouble filters, the sublayer, and the provider.
// Used for clean shutdown/rollback and `bubbled-ctl emergency-reset`.
func (m *Manager) RemoveAll() error {
	engine, err := openEngine()
	if err != nil {
		return err
	}
	defer closeEngine(engine)

	if r1, _, _ := procFwpmTransactionBegin0.Call(engine, 0); r1 != 0 {
		return fmt.Errorf("FwpmTransactionBegin0: 0x%x", r1)
	}
	committed := false
	defer func() {
		if !committed {
			procFwpmTransactionAbort0.Call(engine)
		}
	}()

	if err := deleteOwnFilters(engine); err != nil {
		return err
	}

	r1, _, _ := procFwpmSubLayerDeleteByKey0.Call(engine, uintptr(unsafe.Pointer(&sublayerGUID)))
	if r1 != 0 && !isNotFound(r1) {
		return fmt.Errorf("FwpmSubLayerDeleteByKey0: 0x%x", r1)
	}

	r1, _, _ = procFwpmProviderDeleteByKey0.Call(engine, uintptr(unsafe.Pointer(&providerGUID)))
	if r1 != 0 && !isNotFound(r1) {
		return fmt.Errorf("FwpmProviderDeleteByKey0: 0x%x", r1)
	}

	if r1, _, _ := procFwpmTransactionCommit0.Call(engine); r1 != 0 {
		return fmt.Errorf("FwpmTransactionCommit0: 0x%x", r1)
	}
	committed = true
	return nil
}

// Status checks whether BubbleDouble's sublayer exists and returns how many filters are active.
func (m *Manager) Status() (Status, error) {
	engine, err := openEngine()
	if err != nil {
		return Status{}, err
	}
	defer closeEngine(engine)

	var subPtr uintptr
	r1, _, _ := procFwpmSubLayerGetByKey0.Call(engine, uintptr(unsafe.Pointer(&sublayerGUID)), uintptr(unsafe.Pointer(&subPtr)))
	if isNotFound(r1) {
		return Status{Active: false, FilterCount: 0}, nil
	}
	if r1 != 0 {
		return Status{}, fmt.Errorf("FwpmSubLayerGetByKey0: 0x%x", r1)
	}
	procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&subPtr)))

	filters, err := listOwnFilters(engine)
	if err != nil {
		return Status{Active: true}, err
	}
	return Status{Active: true, FilterCount: len(filters)}, nil
}

func ensureProviderAndSublayer(engine uintptr) error {
	provName, _ := windows.UTF16PtrFromString("BubbleDouble")
	provDesc, _ := windows.UTF16PtrFromString("BubbleDouble Fail-Closed Kill-Switch Provider")
	svcName, _ := windows.UTF16PtrFromString("BubbleDoubleSvc")
	prov := fwpmProvider0{
		providerKey: providerGUID,
		displayData: fwpmDisplayData0{name: provName, description: provDesc},
		flags:       fwpmProviderFlagPersistent,
		serviceName: svcName,
	}
	r1, _, _ := procFwpmProviderAdd0.Call(engine, uintptr(unsafe.Pointer(&prov)), 0)
	if r1 != 0 && r1 != fwpEAlreadyExists {
		return fmt.Errorf("FwpmProviderAdd0: 0x%x", r1)
	}

	subName, _ := windows.UTF16PtrFromString("BubbleDouble Kill-Switch Sublayer")
	subDesc, _ := windows.UTF16PtrFromString("Dedicated high-priority fail-closed sublayer")
	sub := fwpmSubLayer0{
		subLayerKey: sublayerGUID,
		displayData: fwpmDisplayData0{name: subName, description: subDesc},
		flags:       fwpmSubLayerFlagPersistent,
		providerKey: &providerGUID,
		weight:      0xFFFF,
	}
	r1, _, _ = procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(&sub)), 0)
	if r1 != 0 && r1 != fwpEAlreadyExists {
		return fmt.Errorf("FwpmSubLayerAdd0: 0x%x", r1)
	}
	return nil
}

func addFilter(engine uintptr, name string, layer windows.GUID, flags uint32, action uint32, weight uint8, conds []fwpmFilterCondition0) error {
	namePtr, _ := windows.UTF16PtrFromString(name)
	// FWP_UINT64 (pointer to uint64) is accepted for both PERSISTENT and BOOTTIME filters.
	weightVal := uint64(weight)
	f := fwpmFilter0{
		displayData: fwpmDisplayData0{name: namePtr, description: namePtr},
		flags:       flags,
		providerKey: &providerGUID,
		layerKey:    layer,
		subLayerKey: sublayerGUID,
		weight:      fwpValue0{typ: fwpUint64, value: uint64(uintptr(unsafe.Pointer(&weightVal)))},
		action:      fwpmAction0{typ: action},
	}
	if len(conds) > 0 {
		f.numFilterConditions = uint32(len(conds))
		f.filterCondition = &conds[0]
	}
	var id uint64
	r1, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(&weightVal)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(namePtr)
	if r1 != 0 {
		return fmt.Errorf("FwpmFilterAdd0(%s): 0x%x", name, r1)
	}
	return nil
}

type ownedFilter struct {
	key windows.GUID
	id  uint64
}

func deleteOwnFilters(engine uintptr) error {
	filters, err := listOwnFilters(engine)
	if err != nil {
		return err
	}
	zeroGUID := windows.GUID{}
	for _, f := range filters {
		var r1 uintptr
		if f.key != zeroGUID {
			key := f.key
			r1, _, _ = procFwpmFilterDeleteByKey0.Call(engine, uintptr(unsafe.Pointer(&key)))
		} else if f.id != 0 {
			r1, _, _ = procFwpmFilterDeleteById0.Call(engine, uintptr(f.id))
		}
		if r1 != 0 && !isNotFound(r1) {
			return fmt.Errorf("FwpmFilterDelete(id=%d): 0x%x", f.id, r1)
		}
	}
	return nil
}

func listOwnFilters(engine uintptr) ([]ownedFilter, error) {
	// Pass NULL (0) as enumTemplate to enumerate all filters across all layers (including BOOTTIME),
	// then filter by our provider/sublayer GUIDs in Go.
	var enumHandle uintptr
	r1, _, _ := procFwpmFilterCreateEnumHnd0.Call(engine, 0, uintptr(unsafe.Pointer(&enumHandle)))
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmFilterCreateEnumHandle0: 0x%x", r1)
	}
	defer procFwpmFilterDestroyEnumHnd0.Call(engine, enumHandle)

	var out []ownedFilter
	for {
		var entriesPtr **fwpmFilter0
		var numReturned uint32
		r1, _, _ := procFwpmFilterEnum0.Call(
			engine,
			enumHandle,
			256,
			uintptr(unsafe.Pointer(&entriesPtr)),
			uintptr(unsafe.Pointer(&numReturned)),
		)
		if r1 != 0 {
			return nil, fmt.Errorf("FwpmFilterEnum0: 0x%x", r1)
		}
		if numReturned == 0 {
			break
		}
		slice := unsafe.Slice(entriesPtr, numReturned)
		for _, f := range slice {
			if f == nil {
				continue
			}
			if f.subLayerKey == sublayerGUID || (f.providerKey != nil && *f.providerKey == providerGUID) {
				out = append(out, ownedFilter{
					key: f.filterKey,
					id:  f.filterId,
				})
			}
		}
		procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&entriesPtr)))
		if numReturned < 256 {
			break
		}
	}
	return out, nil
}

func getAppIDBlob(exePath string) (*fwpByteBlob, func(), error) {
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, nil, err
	}
	var blobPtr *fwpByteBlob
	r1, _, _ := procFwpmGetAppIdFromFileName0.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&blobPtr)),
	)
	if r1 != 0 {
		return nil, nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%q): 0x%x", exePath, r1)
	}
	free := func() {
		if blobPtr != nil {
			procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&blobPtr)))
		}
	}
	return blobPtr, free, nil
}
