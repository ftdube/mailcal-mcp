package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	issuer   = "https://idp.example/mail/"
	clientID = "mail-client"
	baseURL  = "https://mail.example"
)

var (
	keyOnce sync.Once
	keyA    *rsa.PrivateKey
	keyB    *rsa.PrivateKey
)

func testKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		if keyA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if keyB, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return keyA, keyB
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWK(kid string, k *rsa.PublicKey, extra map[string]string) map[string]string {
	m := map[string]string{"kty": "RSA", "kid": kid, "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
	for a, v := range extra {
		m[a] = v
	}
	return m
}

// idp is a fake JWKS endpoint that counts requests and can be switched off.
type idp struct {
	srv   *httptest.Server
	hits  atomic.Int32
	mu    sync.Mutex
	keys  []map[string]string
	down  bool
	paths []string
}

func newIDP(t *testing.T, keys ...map[string]string) *idp {
	t.Helper()
	p := &idp{keys: keys}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.hits.Add(1)
		p.mu.Lock()
		defer p.mu.Unlock()
		p.paths = append(p.paths, r.URL.Path)
		if p.down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": p.keys})
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idp) set(down bool, keys ...map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = down
	if keys != nil {
		p.keys = keys
	}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type harness struct {
	guard *Guard
	keys  *Keys
	idp   *idp
	clock *clock
	log   *bytes.Buffer
	h     http.Handler
}

func newHarness(t *testing.T, subjects ...string) *harness {
	t.Helper()
	a, _ := testKeys(t)
	p := newIDP(t, rsaJWK("a", &a.PublicKey, nil))
	c := &clock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	keys := NewKeys(p.srv.URL+"/jwks", p.srv.Client())
	keys.now = c.now
	var buf bytes.Buffer
	if len(subjects) == 0 {
		subjects = []string{"someone", "owner"}
	}
	g := NewGuard(Settings{Issuer: issuer, ClientID: clientID, BaseURL: baseURL, AllowedSubjects: subjects}, keys, slog.New(slog.NewTextHandler(&buf, nil)))
	g.now = c.now
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Path", r.URL.Path)
		_, _ = io.WriteString(w, "ok")
	})
	return &harness{guard: g, keys: keys, idp: p, clock: c, log: &buf, h: g.Wrap(next)}
}

func (h *harness) claims(mod func(jwt.MapClaims)) jwt.MapClaims {
	now := h.clock.now()
	c := jwt.MapClaims{
		"iss": issuer, "aud": []string{clientID, "other"}, "sub": "owner",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	if mod != nil {
		mod(c)
	}
	return c
}

func sign(t *testing.T, key *rsa.PrivateKey, kid string, c jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *harness) do(path, authz string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
	if authz != "" {
		r.Header.Set("Authorization", authz)
	}
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, r)
	return w
}

func (h *harness) valid(t *testing.T) string {
	a, _ := testKeys(t)
	return sign(t, a, "a", h.claims(nil))
}

const wantChallenge = `Bearer realm="https://mail.example", resource_metadata="https://mail.example/.well-known/oauth-protected-resource"`

// BRD: FR-AUTH-1
func TestEveryOtherPathNeedsAToken(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{"/mcp", "/unknown", "/", "/healthz", "/health/x"} {
		if w := h.do(p, ""); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := h.do("/mcp", "Bearer "+h.valid(t)); w.Code != http.StatusOK || w.Body.String() != "ok" || w.Header().Get("X-Path") != "/mcp" {
		t.Errorf("valid token: %d %q", w.Code, w.Body.String())
	}
}

// BRD: FR-AUTH-2
func TestPublicPaths(t *testing.T) {
	h := newHarness(t)
	for _, p := range []string{HealthPath, MetadataPath} {
		if w := h.do(p, ""); w.Code != http.StatusOK {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := h.do("/metrics", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("/metrics on the main listener: %d", w.Code)
	}
}

// BRD: FR-AUTH-3
func TestTokenValidation(t *testing.T) {
	h := newHarness(t)
	a, b := testKeys(t)
	now := h.clock.now()
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, h.claims(nil))
	hs.Header["kid"] = "a"
	hsToken, _ := hs.SignedString([]byte("secret-shared-key-of-32-bytes!!"))
	none := jwt.NewWithClaims(jwt.SigningMethodNone, h.claims(nil))
	none.Header["kid"] = "a"
	noneToken, _ := none.SignedString(jwt.UnsafeAllowNoneSignatureType)
	cases := []struct {
		name  string
		token string
		want  int
	}{
		{"valid", sign(t, a, "a", h.claims(nil)), 200},
		{"20 s past exp", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["exp"] = now.Add(-20 * time.Second).Unix() })), 200},
		{"40 s past exp", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["exp"] = now.Add(-40 * time.Second).Unix() })), 401},
		{"nbf 20 s ahead", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["nbf"] = now.Add(20 * time.Second).Unix() })), 200},
		{"nbf 40 s ahead", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["nbf"] = now.Add(40 * time.Second).Unix() })), 401},
		{"iat 40 s ahead", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["iat"] = now.Add(40 * time.Second).Unix() })), 401},
		{"no exp", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { delete(c, "exp") })), 401},
		{"wrong signature", sign(t, b, "a", h.claims(nil)), 401},
		{"alg none", noneToken, 401},
		{"HS256", hsToken, 401},
		{"wrong audience", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["aud"] = "other" })), 401},
		{"issuer without trailing slash", sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["iss"] = strings.TrimSuffix(issuer, "/") })), 401},
		{"no kid", func() string {
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, h.claims(nil))
			s, _ := tok.SignedString(a)
			return s
		}(), 401},
		{"garbage", "not.a.jwt", 401},
	}
	for _, c := range cases {
		if w := h.do("/mcp", "Bearer "+c.token); w.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
	}
}

// BRD: FR-AUTH-4
func TestMissingOrNonBearerHeader(t *testing.T) {
	h := newHarness(t)
	for _, authz := range []string{"", "Basic dXNlcjpwYXNz", "Bearer", "Bearer ", "Token abc", "Bearer a b"} {
		w := h.do("/mcp", authz)
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%q: %d", authz, w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != wantChallenge {
			t.Errorf("%q: WWW-Authenticate %q", authz, got)
		}
	}
	if w := h.do("/mcp", "bearer "+h.valid(t)); w.Code != http.StatusOK {
		t.Errorf("lowercase scheme: %d", w.Code)
	}
}

// BRD: FR-AUTH-5
func TestInvalidTokenBody(t *testing.T) {
	h := newHarness(t)
	a, b := testKeys(t)
	numericSub := sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["sub"] = 42 }))
	for _, tok := range []string{numericSub, sign(t, b, "a", h.claims(nil)), "CANARYxyz.abc.def"} {
		w := h.do("/mcp", "Bearer "+tok)
		if w.Code != http.StatusUnauthorized || w.Body.String() != `{"error":"invalid token"}` {
			t.Errorf("got %d %q", w.Code, w.Body.String())
		}
	}
}

// BRD: FR-AUTH-6
func TestMetadata(t *testing.T) {
	h := newHarness(t)
	w := h.do(MetadataPath, "")
	var m struct {
		Resource               string   `json:"resource"`
		AuthorizationServers   []string `json:"authorization_servers"`
		BearerMethodsSupported []string `json:"bearer_methods_supported"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Resource != baseURL || len(m.AuthorizationServers) != 1 || m.AuthorizationServers[0] != issuer ||
		len(m.BearerMethodsSupported) != 1 || m.BearerMethodsSupported[0] != "header" {
		t.Errorf("got %+v", m)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, MetadataPath, nil)
	rec := httptest.NewRecorder()
	h.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

// BRD: FR-AUTH-7
func TestSubjects(t *testing.T) {
	h := newHarness(t)
	a, _ := testKeys(t)
	for _, c := range []struct {
		name string
		mod  func(jwt.MapClaims)
	}{
		{"missing sub", func(c jwt.MapClaims) { delete(c, "sub") }},
		{"unlisted sub", func(c jwt.MapClaims) { c["sub"] = "intruder-sub" }},
	} {
		h.log.Reset()
		w := h.do("/mcp", "Bearer "+sign(t, a, "a", h.claims(c.mod)))
		if w.Code != http.StatusForbidden || w.Body.String() != `{"error":"forbidden"}` {
			t.Errorf("%s: %d %q", c.name, w.Code, w.Body.String())
		}
		if c.name == "unlisted sub" && !strings.Contains(h.log.String(), "sub=intruder-sub") {
			t.Errorf("log does not name the sub: %s", h.log.String())
		}
	}
	if w := h.do("/mcp", "Bearer "+h.valid(t)); w.Code != http.StatusOK {
		t.Errorf("listed sub among several: %d", w.Code)
	}
}

// BRD: NFR-AUTH-1
func TestJWKSParsing(t *testing.T) {
	a, b := testKeys(t)
	small, err := rsa.GenerateKey(rand.Reader, 1024) // #nosec G403 -- the weak key the parser must reject
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.idp.set(false,
		rsaJWK("a", &a.PublicKey, nil),
		rsaJWK("enc", &b.PublicKey, map[string]string{"use": "enc"}),
		rsaJWK("ps", &b.PublicKey, map[string]string{"alg": "PS256"}),
		rsaJWK("", &b.PublicKey, nil),
		rsaJWK("small", &small.PublicKey, nil),
		map[string]string{"kty": "EC", "kid": "ec", "crv": "P-256", "x": "AA", "y": "AA"},
		rsaJWK("sig", &b.PublicKey, map[string]string{"use": "sig", "alg": "RS256"}),
	)
	if _, err := h.keys.Key(context.Background(), "a"); err != nil {
		t.Fatalf("key without use rejected: %v", err)
	}
	h.keys.mu.RLock()
	got := len(h.keys.keys)
	_, hasSig := h.keys.keys["sig"]
	h.keys.mu.RUnlock()
	if got != 2 || !hasSig {
		t.Errorf("kept %d keys, want a and sig", got)
	}
	for _, p := range h.idp.paths {
		if strings.Contains(p, "openid-configuration") || p != "/jwks" {
			t.Errorf("requested %s", p)
		}
	}
}

// BRD: NFR-AUTH-2
func TestJWKSRefetchLimits(t *testing.T) {
	h := newHarness(t)
	_, b := testKeys(t)
	for range 2 {
		if w := h.do("/mcp", "Bearer "+h.valid(t)); w.Code != 200 {
			t.Fatalf("valid: %d", w.Code)
		}
	}
	if n := h.idp.hits.Load(); n != 1 {
		t.Errorf("two validations with a known key: %d fetches", n)
	}

	// A burst of unknown key IDs within the window causes no refetch.
	for i := range 20 {
		h.do("/mcp", "Bearer "+sign(t, b, "made-up-"+string(rune('a'+i)), h.claims(nil)))
	}
	if n := h.idp.hits.Load(); n != 1 {
		t.Errorf("burst of unknown keys: %d fetches", n)
	}

	// Rotation: after the window, one refetch picks up the new key.
	h.idp.set(false, rsaJWK("b", &b.PublicKey, nil))
	h.clock.add(refetchAfterSuccess)
	if w := h.do("/mcp", "Bearer "+sign(t, b, "b", h.claims(nil))); w.Code != 200 {
		t.Errorf("rotated key: %d", w.Code)
	}
	if n := h.idp.hits.Load(); n != 2 {
		t.Errorf("rotation: %d fetches", n)
	}
}

// BRD: NFR-AUTH-2
func TestJWKSDownAtStartup(t *testing.T) {
	h := newHarness(t)
	h.idp.set(true)
	if w := h.do("/mcp", "Bearer "+h.valid(t)); w.Code != 401 {
		t.Errorf("JWKS down: %d", w.Code)
	}
	h.idp.set(false)
	// Within 10 s of the failure no retry happens.
	h.clock.add(5 * time.Second)
	if w := h.do("/mcp", "Bearer "+h.valid(t)); w.Code != 401 {
		t.Errorf("retried too soon: %d", w.Code)
	}
	if n := h.idp.hits.Load(); n != 1 {
		t.Errorf("fetches: %d", n)
	}
	// After 10 s it retries, and the failure did not start the 5-minute window.
	h.clock.add(5 * time.Second)
	if w := h.do("/mcp", "Bearer "+h.valid(t)); w.Code != 200 {
		t.Errorf("JWKS back: %d", w.Code)
	}
}

// BRD: NFR-AUTH-3
func TestFailureLogHoldsNoHeaderBytes(t *testing.T) {
	h := newHarness(t)
	canary := "CANARY0123456789"
	for _, authz := range []string{"Bearer " + canary, "Basic " + canary, canary} {
		h.log.Reset()
		h.do("/mcp", authz)
		out := h.log.String()
		if strings.Contains(out, canary) || strings.Contains(out, "CANARY") {
			t.Errorf("log holds header bytes: %s", out)
		}
		if !strings.Contains(out, "path=/mcp") || !strings.Contains(out, "authorization_header=true") {
			t.Errorf("log lacks path or header presence: %s", out)
		}
	}
	h.log.Reset()
	h.do("/mcp", "")
	if !strings.Contains(h.log.String(), "authorization_header=false") {
		t.Errorf("missing header not logged: %s", h.log.String())
	}
}

func TestConcurrentUnknownKeysRefetchOnce(t *testing.T) {
	h := newHarness(t)
	_, b := testKeys(t)
	h.do("/mcp", "Bearer "+h.valid(t))
	h.clock.add(refetchAfterSuccess)
	tok := sign(t, b, "unknown", h.claims(nil))
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { h.do("/mcp", "Bearer "+tok) })
	}
	wg.Wait()
	if n := h.idp.hits.Load(); n != 2 {
		t.Errorf("concurrent burst after the window: %d fetches, want 2", n)
	}
}

func TestMalformedJWKS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "{not json") }))
	defer srv.Close()
	k := NewKeys(srv.URL, srv.Client())
	if _, err := k.Key(context.Background(), "a"); err == nil {
		t.Error("malformed JWKS accepted")
	}
	if _, err := NewKeys("http://127.0.0.1:1/jwks", srv.Client()).Key(context.Background(), "a"); err == nil {
		t.Error("unreachable JWKS returned a key")
	}
	bad := []jwk{
		{Kty: "RSA", Kid: "x", N: "!!", E: "AQAB"},
		{Kty: "RSA", Kid: "x", N: "AQAB", E: "!!"},
		{Kty: "RSA", Kid: "x", N: "AQAB", E: ""},
	}
	for _, j := range bad {
		if parseRSA(j) != nil {
			t.Errorf("accepted %+v", j)
		}
	}
}

func TestJWKSWithoutKeysMemberIsAFailure(t *testing.T) {
	for body, wantErr := range map[string]bool{`{}`: true, `{"keys":null}`: true, `{"keys":[]}`: false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		k := NewKeys(srv.URL, srv.Client())
		_, err := k.fetch(context.Background())
		if (err != nil) != wantErr {
			t.Errorf("%s: err %v", body, err)
		}
		srv.Close()
	}
}

func TestWindowsRunFromFetchEnd(t *testing.T) {
	h := newHarness(t)
	// The fetch takes 15 s of clock time and fails: the retry delay must
	// still be 10 s from its end.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h.clock.add(15 * time.Second)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer slow.Close()
	h.keys.uri = slow.URL
	if _, err := h.keys.Key(context.Background(), "a"); err == nil {
		t.Fatal("down JWKS returned a key")
	}
	h.keys.uri = h.idp.srv.URL + "/jwks"
	if _, err := h.keys.Key(context.Background(), "a"); err == nil || h.idp.hits.Load() != 0 {
		t.Errorf("retried immediately after a slow failure: hits %d", h.idp.hits.Load())
	}
	h.clock.add(retryAfterFailure)
	if _, err := h.keys.Key(context.Background(), "a"); err != nil {
		t.Errorf("no retry after the delay: %v", err)
	}
}

type failures struct {
	mu     sync.Mutex
	counts map[int]int
}

func (f *failures) AuthFailure(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counts[status]++
}

// BRD: NFR-OBS-10
func TestRejectionsAreCounted(t *testing.T) {
	h := newHarness(t)
	h.do("/mcp", "") // no recorder yet: nothing to count, nothing to panic on
	rec := &failures{counts: map[int]int{}}
	h.guard.SetRecorder(rec)
	a, _ := testKeys(t)
	h.do("/mcp", "")
	h.do("/mcp", "Bearer not.a.jwt")
	h.do("/mcp", "Bearer "+sign(t, a, "a", h.claims(func(c jwt.MapClaims) { c["sub"] = "intruder-sub" })))
	h.do("/mcp", "Bearer "+h.valid(t))
	h.do(HealthPath, "")
	h.do(MetadataPath, "")
	if want := map[int]int{401: 2, 403: 1}; !maps.Equal(rec.counts, want) {
		t.Errorf("counts %v, want %v", rec.counts, want)
	}
}
