//go:build !windows

package main

type trayCallbacks struct {
	onOpen func()
	onQuit func()
}

func startSystemTray(_ trayCallbacks) {}
func stopSystemTray()                 {}
