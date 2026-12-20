package main

import (
	"embed"
	"log"
	"os"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()
	startHidden := false
	for _, arg := range os.Args[1:] {
		if strings.EqualFold(arg, "--minimized") || strings.EqualFold(arg, "--tray") {
			startHidden = true
			break
		}
	}

	err := wails.Run(&options.App{
		Title:             "BubbleDouble — Сетевая изоляция",
		Width:             1020,
		Height:            700,
		MinWidth:          840,
		MinHeight:         580,
		StartHidden:       startHidden,
		HideWindowOnClose: true,
		BackgroundColour:  &options.RGBA{R: 15, G: 18, B: 25, A: 255},
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		OnStartup:  app.startup,
		OnShutdown: app.shutdown,
		Bind: []any{
			app,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                windows.Dark,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
