// AOS Signer: the seal keys of a company, kept on its own computer.
package main

import (
	"embed"
	"io/fs"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/algeria-open-standard/signer/internal/core"
	"github.com/algeria-open-standard/signer/internal/localapi"
	"github.com/algeria-open-standard/signer/internal/ui"
)

//go:embed all:frontend/dist
var assets embed.FS

// native is what the window gives the interface: the file dialogs of the system.
type native struct {
	app    *application.App
	window *application.WebviewWindow
}

func (n *native) PickFile() (string, error) {
	return n.app.Dialog.OpenFile().AttachToWindow(n.window).CanChooseFiles(true).AddFilter("Algeria Open Standard (*.hr, *.firm, *.books, *.invoice)", "*.hr;*.firm;*.books;*.invoice").AddFilter("All files (*.*)", "*.*").PromptForSingleSelection()
}

func (n *native) SaveFile(suggested string, data []byte) (bool, error) {
	path, err := n.app.Dialog.SaveFile().AttachToWindow(n.window).SetFilename(suggested).PromptForSingleSelection()
	if err != nil || path == "" {
		return false, nil
	}
	return true, os.WriteFile(path, data, 0o600)
}

func main() {
	dir, err := core.DataDir()
	if err != nil {
		log.Fatal(err)
	}
	signer, err := core.New(dir)
	if err != nil {
		log.Fatal(err)
	}
	api := &localapi.Server{App: signer, Port: core.Port}
	bridge := &native{}
	pages := &ui.Handler{App: signer, Native: bridge, APIRunning: api.Running, APISync: api.Sync}
	routes := pages.Routes()
	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatal(err)
	}

	var window *application.WebviewWindow
	forward := func() {
		if window == nil {
			return
		}
		if window.IsMinimised() {
			window.UnMinimise()
		}
		window.Show()
		window.Focus()
	}
	app := application.New(application.Options{
		Name:        "AOS Signer",
		Description: "The seal keys of a company, kept on its own computer",
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(dist),
			// what the window asks of the application goes to it; the rest is the page and its files
			Middleware: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasPrefix(r.URL.Path, "/ui/") {
						routes.ServeHTTP(w, r)
						return
					}
					next.ServeHTTP(w, r)
				})
			},
			DisableLogging: true,
		},
		// one keystore, one window: a second launch brings the first forward
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID:               "org.algeria-open-standard.signer",
			OnSecondInstanceLaunch: func(application.SecondInstanceData) { forward() },
		},
		OnShutdown: func() {
			api.Stop()
			signer.Lock()
		},
	})
	window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "AOS Signer",
		Width:            1120,
		Height:           740,
		MinWidth:         940,
		MinHeight:        620,
		BackgroundColour: application.NewRGB(251, 249, 244),
		URL:              "/",
	})
	bridge.app, bridge.window = app, window
	// a request that arrives through the local API brings the window forward: nothing is approved unseen
	signer.Notify = forward
	if err := api.Sync(); err != nil {
		log.Printf("the local API could not listen on port %d: %v", core.Port, err)
	}
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
