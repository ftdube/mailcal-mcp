// Command mailcal-mcp-pages serves the deployment's two public pages, the home
// page and the privacy policy, which Google's OAuth consent screen links to.
// It runs as its own Deployment: it imports nothing from the server, holds no
// credential, and its pod may make no connection (decisions/2026-12-22-the-consent-pages-are-a-separate-deployment.md).
package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

//go:embed pages/*.html
var files embed.FS

// Paths maps each served path to its embedded file; nothing else is served.
var Paths = map[string]string{
	"/":        "pages/index.html",
	"/privacy": "pages/privacy.html",
}

const (
	defaultAddr = ":8080"
	grace       = 10 * time.Second
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv("LISTEN_ADDR"), nil); err != nil {
		log.Fatal(err)
	}
}

// run serves until ctx ends; the bound address goes to ready when non-nil.
func run(ctx context.Context, addr string, ready chan<- string) error {
	if addr == "" {
		addr = defaultAddr
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("LISTEN_ADDR %q: %w", addr, err)
	}
	h, err := handler()
	if err != nil {
		return err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	if ready != nil {
		ready <- ln.Addr().String()
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	log.Printf("serving pages on %s", ln.Addr())
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace)
	defer cancel()
	err = srv.Shutdown(shutdown)
	if serr := <-served; !errors.Is(serr, http.ErrServerClosed) && err == nil {
		err = serr
	}
	return err
}

// handler serves the embedded pages, read once at start.
func handler() (http.Handler, error) {
	pages := make(map[string][]byte, len(Paths))
	for path, name := range Paths {
		b, err := files.ReadFile(name)
		if err != nil {
			return nil, err
		}
		pages[path] = b
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Pages hold no script, image or form: the browser may load nothing
		// beyond the document and its inline style.
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		body, ok := pages[r.URL.Path]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "public, max-age=3600")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	}), nil
}
