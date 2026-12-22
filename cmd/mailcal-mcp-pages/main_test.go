package main

import (
	"context"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// response is what a request got: status, headers and body.
type response struct {
	StatusCode int
	Header     http.Header
	Body       string
}

func serve(t *testing.T, method, path string) response {
	t.Helper()
	h, err := handler()
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), method, path, nil))
	return response{rec.Code, rec.Header(), rec.Body.String()}
}

// BRD: FR-PAGE-1
func TestServesExactlyTheTwoPages(t *testing.T) {
	for path, name := range Paths {
		want, err := files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		r := serve(t, http.MethodGet, path)
		if r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "text/html; charset=utf-8" || r.Body != string(want) {
			t.Errorf("GET %s: %d %q, want 200 text/html with %s", path, r.StatusCode, r.Header.Get("Content-Type"), name)
		}
		r = serve(t, http.MethodHead, path)
		if r.StatusCode != http.StatusOK || r.Body != "" {
			t.Errorf("HEAD %s: %d with a body", path, r.StatusCode)
		}
		for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions} {
			if r := serve(t, m, path); r.StatusCode != http.StatusMethodNotAllowed || r.Header.Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s: %d, want 405 with Allow", m, path, r.StatusCode)
			}
		}
	}
	for _, p := range []string{"/index.html", "/privacy/", "/pages/privacy.html", "/health", "/mcp", "/.well-known/oauth-protected-resource", "/PRIVACY"} {
		if r := serve(t, http.MethodGet, p); r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", p, r.StatusCode)
		}
	}
	if !strings.Contains(serve(t, http.MethodGet, "/").Body, `href="/privacy"`) {
		t.Error("the home page does not link to the privacy policy")
	}
}

// BRD: FR-PAGE-2
func TestPrivacyPolicyStatesWhatGoogleAsks(t *testing.T) {
	page := serve(t, http.MethodGet, "/privacy").Body
	for _, want := range []string{
		"gmail.readonly", "calendar.events.readonly", "Mail.Read",
		"redacts the identifiers the operator configures",
		"depend on that configuration",
		"It stores no message or event content",
		"It stores only the OAuth refresh tokens",
		"not sold, not shared with anyone else",
		"adheres to the <a href=\"https://developers.google.com/terms/api-services-user-data-policy\">Google API Services User Data Policy</a>, including the Limited Use requirements",
		"Access ends when the operator revokes it at the provider",
		"leaves the grant in place until it is revoked at the provider",
		"usually within an hour",
		"Only the sign-in accounts the operator allows can use it",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the privacy policy lacks %q", want)
		}
	}
}

// BRD: NFR-PAGE-2
func TestHeadersLockThePageDown(t *testing.T) {
	for _, p := range []string{"/", "/privacy", "/missing"} {
		h := serve(t, http.MethodGet, p).Header
		csp := h.Get("Content-Security-Policy")
		for _, d := range []string{"default-src 'none'", "frame-ancestors 'none'", "form-action 'none'", "base-uri 'none'"} {
			if !strings.Contains(csp, d) {
				t.Errorf("%s: CSP %q lacks %s", p, csp, d)
			}
		}
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: headers %v", p, h)
		}
	}
	for _, name := range Paths {
		b, _ := files.ReadFile(name)
		for _, banned := range []string{"<script", "<img", "<form", "<iframe", "<link", "src="} {
			if strings.Contains(strings.ToLower(string(b)), banned) {
				t.Errorf("%s holds %s", name, banned)
			}
		}
	}
}

// BRD: NFR-PAGE-1
func TestImportsOnlyTheStandardLibraryForServing(t *testing.T) {
	allowed := map[string]bool{
		"context": true, "embed": true, "errors": true, "fmt": true, "log": true,
		"net": true, "net/http": true, "os": true, "os/signal": true, "syscall": true, "time": true,
	}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if !allowed[path] {
				t.Errorf("%s imports %s: the pages binary may use only the listed standard packages", name, path)
			}
		}
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	// Serving needs a listener; nothing here may dial out.
	for _, banned := range []string{"http.Get", "http.Post", "http.Client", "http.DefaultClient", "net.Dial", "Dialer", "r.URL.RawQuery", "log.Print(r", "log.Printf(\"%s\", r"} {
		if strings.Contains(string(src), banned) {
			t.Errorf("main.go uses %s", banned)
		}
	}
}

// BRD: FR-PAGE-1
func TestRunServesUntilCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- run(ctx, "127.0.0.1:0", ready) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("run returned early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("not ready")
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/privacy", nil)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Errorf("GET /privacy: %d", r.StatusCode)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("run: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("did not stop")
	}
}

func TestRunRefusesAnAddressWithoutPort(t *testing.T) {
	if err := run(context.Background(), "8080", nil); err == nil {
		t.Error("LISTEN_ADDR=8080 accepted")
	}
}
