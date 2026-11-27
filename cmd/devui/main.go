// devui serves the interface of AOS Signer to a plain browser, for
// development and for screenshots: the same handlers, without the window.
// It is never shipped. usage: AOS_SIGNER_DIR=<scratch> go run ./cmd/devui [-addr 127.0.0.1:47616] [-dist frontend/dist] [-port 47615]
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/algeria-open-standard/signer/internal/core"
	"github.com/algeria-open-standard/signer/internal/localapi"
	"github.com/algeria-open-standard/signer/internal/ui"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:47616", "where the interface is served")
	dist := flag.String("dist", "frontend/dist", "the built interface")
	port := flag.Int("port", core.Port, "the port of the local API")
	flag.Parse()
	if os.Getenv("AOS_SIGNER_DIR") == "" {
		log.Fatal("set AOS_SIGNER_DIR to a scratch directory: this tool must not touch a real keystore")
	}
	dir, _ := core.DataDir()
	signer, err := core.New(dir)
	if err != nil {
		log.Fatal(err)
	}
	api := &localapi.Server{App: signer, Port: *port}
	if err := api.Sync(); err != nil {
		log.Printf("local API: %v", err)
	}
	routes := (&ui.Handler{App: signer, APIRunning: api.Running, APISync: api.Sync}).Routes()
	files := http.FileServer(http.Dir(*dist))
	log.Printf("interface on http://%s, local API on 127.0.0.1:%d, data in %s", *addr, *port, dir)
	log.Fatal(http.ListenAndServe(*addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ui/") {
			routes.ServeHTTP(w, r)
			return
		}
		files.ServeHTTP(w, r)
	})))
}
