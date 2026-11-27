package main

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/fafuehx/audit-code/internal/desktop"
	"github.com/fafuehx/audit-code/web"
)

const appVersion = "1.2.0"

func main() {
	distFS, err := fs.Sub(web.DistFS, "dist")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load embedded UI assets: %v\n", err)
		os.Exit(1)
	}

	app := desktop.NewApp(appVersion)

	err = wails.Run(&options.App{
		Title:            "Audit Code — Code Secret & Sensitive Data Scanner",
		Width:            1340,
		Height:           860,
		MinWidth:         1024,
		MinHeight:        680,
		BackgroundColour: &options.RGBA{R: 5, G: 5, B: 7, A: 255}, // Deep pitch-black (#050507)
		AssetServer: &assetserver.Options{
			Assets: distFS,
		},
		OnStartup: app.Startup,
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			Theme:                windows.Dark,
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			CustomTheme: &windows.ThemeSettings{
				DarkModeTitleBar:          windows.RGB(5, 5, 7),
				DarkModeTitleBarInactive:  windows.RGB(10, 10, 14),
				DarkModeTitleText:         windows.RGB(244, 244, 245),
				DarkModeTitleTextInactive: windows.RGB(148, 163, 184),
				DarkModeBorder:            windows.RGB(28, 28, 34),
				DarkModeBorderInactive:    windows.RGB(18, 18, 22),
			},
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Audit Code Desktop exited with error: %v\n", err)
		os.Exit(1)
	}
}
