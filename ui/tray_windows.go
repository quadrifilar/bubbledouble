//go:build windows

package main

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	modShell32              = windows.NewLazySystemDLL("shell32.dll")
	modKernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetModuleHandleW    = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow       = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	procLoadIconW           = modUser32.NewProc("LoadIconW")
	procCreatePopupMenu     = modUser32.NewProc("CreatePopupMenu")
	procDestroyMenu         = modUser32.NewProc("DestroyMenu")
	procAppendMenuW         = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu      = modUser32.NewProc("TrackPopupMenu")
	procGetCursorPos        = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procShellNotifyIconW    = modShell32.NewProc("Shell_NotifyIconW")
)

const (
	wmDestroy     = 0x0002
	wmCommand     = 0x0111
	wmUser        = 0x0400
	wmTrayIcon    = wmUser + 1
	wmLButtonUp   = 0x0202
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205
	nimAdd        = 0x00000000
	nimDelete     = 0x00000002
	nifMessage    = 0x00000001
	nifIcon       = 0x00000002
	nifTip        = 0x00000004
	mfString      = 0x00000000
	mfSeparator   = 0x00000800
	tpmBottomAlign = 0x0020
	tpmLeftAlign  = 0x0000
	idiShield     = 32518
	idiApp        = 32512

	menuIDOpen   = 1001
	menuIDLaunch = 1002
	menuIDQuit   = 1003
)

type wndClassExW struct {
	size       uint32
	style      uint32
	wndProc    uintptr
	clsExtra   int32
	wndExtra   int32
	instance   uintptr
	icon       uintptr
	cursor     uintptr
	background uintptr
	menuName   *uint16
	className  *uint16
	iconSm     uintptr
}

type point struct {
	x, y int32
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hwnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

type trayCallbacks struct {
	onOpen   func()
	onLaunch func()
	onQuit   func()
}

var (
	globalTrayCB   trayCallbacks
	globalTrayHWND uintptr
)

func startSystemTray(cb trayCallbacks) {
	globalTrayCB = cb
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procGetModuleHandleW.Call(0)
		className, _ := windows.UTF16PtrFromString("BubbleDoubleTrayClass")

		wc := wndClassExW{
			size:      uint32(unsafe.Sizeof(wndClassExW{})),
			wndProc:   syscall.NewCallback(trayWndProc),
			instance:  hInst,
			className: className,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		hwnd, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(className)),
			uintptr(unsafe.Pointer(className)),
			0, 0, 0, 0, 0,
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}
		globalTrayHWND = hwnd

		icon, _, _ := procLoadIconW.Call(0, uintptr(idiShield))
		if icon == 0 {
			icon, _, _ = procLoadIconW.Call(0, uintptr(idiApp))
		}

		var nid notifyIconDataW
		nid.cbSize = uint32(unsafe.Sizeof(nid))
		nid.hwnd = hwnd
		nid.uID = 1
		nid.uFlags = nifMessage | nifIcon | nifTip
		nid.uCallbackMessage = wmTrayIcon
		nid.hIcon = icon
		tip, _ := windows.UTF16FromString("BubbleDouble — Сетевая изоляция")
		copy(nid.szTip[:], tip)

		procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
		defer procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))

		var m msg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
}

func stopSystemTray() {
	if globalTrayHWND != 0 {
		procPostMessageW.Call(globalTrayHWND, wmDestroy, 0, 0)
	}
}

func trayWndProc(hwnd uintptr, uMsg uint32, wParam, lParam uintptr) uintptr {
	switch uMsg {
	case wmTrayIcon:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDbl:
			if globalTrayCB.onOpen != nil {
				globalTrayCB.onOpen()
			}
		case wmRButtonUp:
			showTrayMenu(hwnd)
		}
		return 0
	case wmCommand:
		switch uint32(wParam & 0xFFFF) {
		case menuIDOpen:
			if globalTrayCB.onOpen != nil {
				globalTrayCB.onOpen()
			}
		case menuIDLaunch:
			if globalTrayCB.onLaunch != nil {
				go globalTrayCB.onLaunch()
			}
		case menuIDQuit:
			if globalTrayCB.onQuit != nil {
				globalTrayCB.onQuit()
			}
		}
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(uMsg), wParam, lParam)
	return ret
}

func showTrayMenu(hwnd uintptr) {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	appendItem := func(id uintptr, label string) {
		p, _ := windows.UTF16PtrFromString(label)
		procAppendMenuW.Call(menu, mfString, id, uintptr(unsafe.Pointer(p)))
	}
	appendItem(menuIDOpen, "Открыть BubbleDouble")
	appendItem(menuIDLaunch, "Запустить Antigravity (Gatekeeper)")
	procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	appendItem(menuIDQuit, "Выход")

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(menu, tpmBottomAlign|tpmLeftAlign, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
}
