package provider

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/auth"
)

// trust makes the shared client accept a TLS test server's certificate.
func trust(t *testing.T, c *http.Client, srv *httptest.Server) {
	t.Helper()
	c.Transport.(*guard).next.(*http.Transport).TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig
}

// BRD: FR-PROV-3
func TestSharedClientTimeouts(t *testing.T) {
	c, err := NewClient("https://idp.example/jwks")
	if err != nil {
		t.Fatal(err)
	}
	tr := c.Transport.(*guard).next.(*http.Transport)
	if c.Timeout != 30*time.Second || tr.TLSHandshakeTimeout != 5*time.Second || tr.ResponseHeaderTimeout != 10*time.Second || DialTimeout != 5*time.Second {
		t.Errorf("timeouts: total %v, TLS %v, headers %v", c.Timeout, tr.TLSHandshakeTimeout, tr.ResponseHeaderTimeout)
	}
	if tr.Proxy != nil {
		t.Error("the client honours a proxy")
	}
}

// BRD: FR-PROV-3
func TestJWKSFetcherUsesSharedClient(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL + "/jwks")
	if err != nil {
		t.Fatal(err)
	}
	trust(t, c, srv)
	got, err := auth.NewKeys(srv.URL+"/jwks", c).Key(context.Background(), "k")
	if err != nil || got.N.Cmp(key.N) != 0 {
		t.Fatalf("JWKS over the shared client: %v", err)
	}
}

// BRD: FR-PROV-3
func TestStalledHeadersFailAtTenSeconds(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 10 s")
	}
	t.Parallel()
	stop := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(stop)
	c, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	trust(t, c, srv)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	start := time.Now()
	resp, err := c.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("stalled headers did not fail")
	}
	if d := time.Since(start); d < 10*time.Second || d > 12*time.Second {
		t.Errorf("failed after %v, want 10 s", d)
	}
}

type countingTransport struct{ n atomic.Int32 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("dialed")
}

// BRD: FR-PROV-6
func TestAllowlistRefusesBeforeDialing(t *testing.T) {
	c, err := NewClient("http://idp.auth.svc:9000/jwks")
	if err != nil {
		t.Fatal(err)
	}
	next := &countingTransport{}
	c.Transport.(*guard).next = next
	for _, u := range []string{
		"http://graph.microsoft.com/v1.0/me",
		"https://graph.microsoft.com:8443/v1.0/me",
		"https://evil.example/",
		"https://graph.microsoft.com.evil.example/",
		"http://idp.auth.svc:9001/jwks",
		"https://idp.auth.svc:9000/jwks",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if resp, err := c.Do(req); err == nil || !strings.Contains(err.Error(), "not on the allowlist") {
			if resp != nil {
				_ = resp.Body.Close()
			}
			t.Errorf("%s: %v", u, err)
		}
	}
	if next.n.Load() != 0 {
		t.Fatalf("%d refused requests reached the transport", next.n.Load())
	}
	for _, u := range []string{
		"https://graph.microsoft.com/v1.0/me",
		"https://GMAIL.googleapis.com:443/x",
		"https://login.microsoftonline.com/consumers",
		"https://oauth2.googleapis.com/token",
		"https://www.googleapis.com/calendar/v3",
		"http://idp.auth.svc:9000/jwks",
	} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if resp, err := c.Do(req); err == nil || !strings.Contains(err.Error(), "dialed") {
			if resp != nil {
				_ = resp.Body.Close()
			}
			t.Errorf("%s was not let through: %v", u, err)
		}
	}
	if _, err := NewClient("::"); err == nil {
		t.Error("a malformed JWKS URI was accepted")
	}
}

// BRD: FR-PROV-7
func TestRedirectOffAllowlistRefused(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, "https://evil.example/collect", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		default:
			_, _ = io.WriteString(w, "{}")
		}
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	trust(t, c, srv)
	for _, path := range []string{"/away", "/loop"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+path, nil)
		if resp, err := c.Do(req); err == nil {
			_ = resp.Body.Close()
			t.Errorf("%s followed", path)
		}
	}
}

type fakeTokens struct {
	mu        sync.Mutex
	tok       string
	refreshes int
	err       error
}

func (f *fakeTokens) Token(context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tok, f.err
}

func (f *fakeTokens) Refresh(_ context.Context, stale string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return "", f.err
	}
	if f.tok == stale {
		f.refreshes++
		f.tok = stale + "+"
	}
	return f.tok, nil
}

type fakeRecorder struct{ errors atomic.Int32 }

func (r *fakeRecorder) ProviderError(string) { r.errors.Add(1) }

func api(srv *httptest.Server) (*API, *fakeTokens, *fakeRecorder) {
	tok, rec := &fakeTokens{tok: "t"}, &fakeRecorder{}
	return &API{Name: "outlook", Client: srv.Client(), Tokens: tok, Recorder: rec}, tok, rec
}

// BRD: FR-PROV-4
func TestBodyCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 6 << 20
		if r.URL.Path == "/exact" {
			n = MaxBody - 2
		}
		_, _ = io.WriteString(w, `"`+strings.Repeat("a", n)+`"`)
	}))
	defer srv.Close()
	a, _, rec := api(srv)
	var out string
	if err := a.GetJSON(context.Background(), srv.URL+"/big", nil, &out); !errors.Is(err, ErrTooLarge) || out != "" {
		t.Errorf("6 MiB: %v, parsed %d bytes", err, len(out))
	}
	if rec.errors.Load() != 1 {
		t.Errorf("errors counted %d", rec.errors.Load())
	}
	if err := a.GetJSON(context.Background(), srv.URL+"/exact", nil, &out); err != nil {
		t.Errorf("5 MiB: %v", err)
	}
}

func TestStatusDecidesOverOversizedBody(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch {
		case r.URL.Path == "/503":
			w.WriteHeader(http.StatusServiceUnavailable)
		case n == 1:
			w.WriteHeader(http.StatusUnauthorized)
		default:
			_, _ = io.WriteString(w, "{}")
			return
		}
		_, _ = io.WriteString(w, strings.Repeat("x", 6<<20))
	}))
	defer srv.Close()
	a, tok, _ := api(srv)
	var out any
	if err := a.GetJSON(context.Background(), srv.URL+"/401", nil, &out); err != nil || tok.refreshes != 1 {
		t.Errorf("oversized 401: %v, %d refreshes", err, tok.refreshes)
	}
	if err := a.GetJSON(context.Background(), srv.URL+"/503", nil, &out); err == nil || err.Error() != "outlook unavailable (503)" {
		t.Errorf("oversized 503: %v", err)
	}
}

// BRD: FR-PROV-5
func TestContextAbortsRequest(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(stop)
	a, _, _ := api(srv)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	var out any
	err := a.GetJSON(ctx, srv.URL, nil, &out)
	if !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Errorf("err %v after %v", err, time.Since(start))
	}
}

// BRD: FR-PROV-8
func TestUnauthorizedRefreshesOnce(t *testing.T) {
	var hits atomic.Int32
	failures := int32(1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= failures {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"auth": r.Header.Get("Authorization")})
	}))
	defer srv.Close()

	a, tok, rec := api(srv)
	var out struct{ Auth string }
	if err := a.GetJSON(context.Background(), srv.URL, nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.Auth != "Bearer t+" || tok.refreshes != 1 || hits.Load() != 2 || rec.errors.Load() != 0 {
		t.Errorf("auth %q, refreshes %d, hits %d, errors %d", out.Auth, tok.refreshes, hits.Load(), rec.errors.Load())
	}

	hits.Store(0)
	failures = 2
	a, tok, rec = api(srv)
	err := a.GetJSON(context.Background(), srv.URL, nil, &out)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 401 || tok.refreshes != 1 || hits.Load() != 2 || rec.errors.Load() != 1 {
		t.Errorf("err %v, refreshes %d, hits %d, errors %d", err, tok.refreshes, hits.Load(), rec.errors.Load())
	}
	if err.Error() != "outlook request failed (401)" {
		t.Errorf("text %q", err)
	}

	hits.Store(0)
	failures = 1
	a, tok, _ = api(srv)
	tok.err = errors.New("outlook authorization expired; reseed the refresh token")
	if err := a.GetJSON(context.Background(), srv.URL, nil, &out); err != tok.err {
		t.Errorf("token failure: %v", err)
	}
}

// BRD: FR-PROV-11
func TestNoRetryOnThrottleOrServerError(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(status)
		}))
		a, _, rec := api(srv)
		var out any
		err := a.GetJSON(context.Background(), srv.URL, nil, &out)
		want := "outlook unavailable (" + map[int]string{429: "429", 503: "503"}[status] + ")"
		if err == nil || err.Error() != want || hits.Load() != 1 || rec.errors.Load() != 1 {
			t.Errorf("%d: err %v, hits %d, errors %d", status, err, hits.Load(), rec.errors.Load())
		}
		srv.Close()
	}
}

const rateLimitBody = `{"error":{"code":403,"message":"CANARY-BODY","errors":[{"message":"CANARY-BODY","domain":"usageLimits","reason":"%s"}]}}`

// BRD: FR-PROV-12
func TestRateLimited403IsRetried(t *testing.T) {
	for _, reason := range []string{"rateLimitExceeded", "userRateLimitExceeded"} {
		var hits atomic.Int32
		refusals := int32(2)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if hits.Add(1) <= refusals {
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintf(w, rateLimitBody, reason)
				return
			}
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer srv.Close()
		a, tok, rec := api(srv)
		var waits []time.Duration
		a.pause = func(_ context.Context, d time.Duration) error {
			waits = append(waits, d)
			return nil
		}

		var out struct{ OK bool }
		if err := a.GetJSON(context.Background(), srv.URL, nil, &out); err != nil || !out.OK {
			t.Fatalf("%s: err %v, out %+v", reason, err, out)
		}
		if hits.Load() != 3 || len(waits) != 2 || rec.errors.Load() != 0 || tok.refreshes != 0 {
			t.Errorf("%s: hits %d, waits %v, errors %d, refreshes %d", reason, hits.Load(), waits, rec.errors.Load(), tok.refreshes)
		}

		// Refused every time: one request and four retries, then one error
		// naming the limit.
		hits.Store(0)
		refusals, waits = 100, nil
		err := a.GetJSON(context.Background(), srv.URL, nil, &out)
		if err == nil || err.Error() != "outlook rate limited (403: "+reason+")" || hits.Load() != 5 || rec.errors.Load() != 1 {
			t.Errorf("%s: err %v, hits %d, errors %d", reason, err, hits.Load(), rec.errors.Load())
		}
		for i, base := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second} {
			if i >= len(waits) || waits[i] < base || waits[i] >= base+time.Second {
				t.Errorf("%s: wait %d of %v, want %v plus under 1 s", reason, i, waits, base)
			}
		}
	}
}

// BRD: FR-PROV-12, FR-PROV-13
func TestOther403IsNamedAndNotRetried(t *testing.T) {
	for body, want := range map[string]string{
		fmt.Sprintf(rateLimitBody, "insufficientPermissions"):                  "403: insufficientPermissions",
		fmt.Sprintf(rateLimitBody, "domainPolicy"):                             "403: domainPolicy",
		fmt.Sprintf(rateLimitBody, "dailyLimitExceeded"):                       "403: dailyLimitExceeded",
		fmt.Sprintf(rateLimitBody, "accessNotConfigured"):                      "403: accessNotConfigured",
		fmt.Sprintf(rateLimitBody, "CANARY-REASON"):                            "403: unrecognized reason",
		`{"error":{"code":"ErrorAccessDenied","message":"rateLimitExceeded"}}`: "403",
		"rateLimitExceeded": "403",
		"":                  "403",
	} {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, body)
		}))
		a, _, rec := api(srv)
		a.pause = func(context.Context, time.Duration) error {
			t.Errorf("%q: waited", body)
			return nil
		}
		var out any
		err := a.GetJSON(context.Background(), srv.URL, nil, &out)
		if err == nil || err.Error() != "outlook request failed ("+want+")" || hits.Load() != 1 || rec.errors.Load() != 1 {
			t.Errorf("%q: err %v, hits %d, errors %d", body, err, hits.Load(), rec.errors.Load())
		}
		srv.Close()
	}
}

// BRD: FR-PROV-5, FR-PROV-12
func TestCancelEndsTheRateLimitWait(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, rateLimitBody, "rateLimitExceeded")
	}))
	defer srv.Close()
	a, _, _ := api(srv)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	var out any
	err := a.GetJSON(ctx, srv.URL, nil, &out)
	if !errors.Is(err, context.Canceled) || hits.Load() != 1 || time.Since(start) > 900*time.Millisecond {
		t.Errorf("err %v, hits %d after %v", err, hits.Load(), time.Since(start))
	}
}

// BRD: NFR-DATA-4
func TestErrorsNeverCarryTheBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad-json" {
			_, _ = io.WriteString(w, "{CANARY-BODY")
			return
		}
		http.Error(w, "CANARY-BODY", http.StatusBadRequest)
	}))
	defer srv.Close()
	a, _, _ := api(srv)
	var out any
	for _, path := range []string{"/status", "/bad-json"} {
		err := a.GetJSON(context.Background(), srv.URL+path+"?q=CANARY-QUERY", nil, &out)
		if err == nil || strings.Contains(err.Error(), "CANARY") {
			t.Errorf("%s: %v", path, err)
		}
	}
	// A transport failure's own error names the URL, query included.
	a.Client = &http.Client{Transport: &countingTransport{}}
	if err := a.GetJSON(context.Background(), srv.URL+"?q=CANARY-QUERY", nil, &out); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("transport: %v", err)
	}
	if _, err := ReadBody(errReader{}); err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Errorf("read: %v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("CANARY-READ") }

func TestHelpers(t *testing.T) {
	if Domain("A.B@Mail.Example") != "mail.example" || Domain("nobody") != "" {
		t.Error("Domain")
	}
	for q, want := range map[string]bool{"": true, "(a OR b)": true, "a) OR (b": false, "((a)": false, "x": true} {
		if BalancedParens(q) != want {
			t.Errorf("BalancedParens(%q)", q)
		}
	}
	if (&StatusError{Provider: "gmail", Status: 404}).Error() != "gmail request failed (404)" {
		t.Error("StatusError text")
	}
}
