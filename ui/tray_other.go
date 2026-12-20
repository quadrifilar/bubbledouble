//go:build !windows

package main

type trayCallbacks struct {
	onOpen   func()
	onLaunch func()
	onQuit   func()
}

func startSystemTray(_ trayCallbacks) {}
func stopSystemTray()                 {}
