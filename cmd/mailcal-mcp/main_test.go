package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ftdube/mailcal-mcp/internal/config"
	"github.com/ftdube/mailcal-mcp/internal/metrics"
	"github.com/ftdube/mailcal-mcp/internal/tools"
)

const (
	issuer   = "https://idp.example"
	jwksURI  = "https://idp.example/jwks"
	clientID = "mcp-client"
	subject  = "user-1"
)

// freeAddr returns a loopback address with a port free a moment ago; the
// configuration refuses port 0.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func env(t *testing.T) map[string]string {
	return map[string]string{
		"OIDC_ISSUER":      issuer,
		"OIDC_JWKS_URI":    jwksURI,
		"MCP_CLIENT_ID":    clientID,
		"MCP_BASE_URL":     "https://mail.example",
		"ALLOWED_SUBJECTS": subject,
		"POLICY_PATH":      "../../deploy/policy.yaml",
		"STATE_PATH":       t.TempDir(),
		"MS_CLIENT_ID":     "ms-client",
		"MS_REFRESH_TOKEN": "seed-refresh",
		"LISTEN_ADDR":      freeAddr(t),
		"METRICS_ADDR":     freeAddr(t),
	}
}

// fakeUpstream answers every provider and identity-provider request in
// process, standing in for the host-allowlisted client.
type fakeUpstream struct {
	key *rsa.PrivateKey

	mu    sync.Mutex
	paths []string
}

func (f *fakeUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.paths = append(f.paths, r.URL.Host+r.URL.Path)
	f.mu.Unlock()
	var body any
	switch r.URL.Host + r.URL.Path {
	case "idp.example/jwks":
		b64 := base64.RawURLEncoding.EncodeToString
		body = map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64(f.key.N.Bytes()), "e": b64(big.NewInt(int64(f.key.E)).Bytes()),
		}}}
	case "login.microsoftonline.com/consumers/oauth2/v2.0/token":
		body = map[string]any{"access_token": "access-1", "token_type": "Bearer", "expires_in": 3600}
	case "graph.microsoft.com/v1.0/me/mailFolders/inbox":
		body = map[string]string{"id": "INBOX-ID"}
	case "graph.microsoft.com/v1.0/me/mailFolders/inbox/messages":
		if r.Header.Get("Authorization") != "Bearer access-1" {
			return reply(http.StatusUnauthorized, map[string]string{}), nil
		}
		body = map[string]any{"value": []map[string]any{{
			"id": "AAMk1", "receivedDateTime": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
			"from":    map[string]any{"emailAddress": map[string]string{"name": "Shop", "address": "news@shop.example"}},
			"subject": "Your order shipped", "bodyPreview": "It is on its way", "isRead": false,
			"parentFolderId": "INBOX-ID",
		}}}
	default:
		return reply(http.StatusNotFound, map[string]string{}), nil
	}
	return reply(http.StatusOK, body), nil
}

func reply(status int, body any) *http.Response {
	b, _ := json.Marshal(body)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(b)),
	}
}

func token(t *testing.T, key *rsa.PrivateKey, sub string) string {
	t.Helper()
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer, "aud": clientID, "sub": sub,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

func TestServerEndToEnd(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	vars := env(t)
	log := slog.New(slog.DiscardHandler)
	cfg, err := config.Load(func(k string) string { return vars[k] }, log)
	if err != nil {
		t.Fatal(err)
	}
	up := &fakeUpstream{key: key}
	var audit bytes.Buffer
	m := metrics.New(cfg.Policy, &audit)
	srv := httptest.NewServer(handler(cfg, &http.Client{Transport: up}, log, m))
	defer srv.Close()

	// Refused without a token, and with one for another subject.
	for _, auth := range []string{"", "Bearer " + token(t, key, "someone-else")} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+MCPPath, strings.NewReader(`{}`))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			t.Errorf("token %v: status %d", auth != "", resp.StatusCode)
		}
	}

	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{
		Endpoint:   srv.URL + MCPPath,
		HTTPClient: &http.Client{Transport: bearer{token(t, key, subject), http.DefaultTransport}},
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	list, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Tools) != 3 {
		t.Errorf("%d tools", len(list.Tools))
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "list_mail", Arguments: map[string]any{"account": "outlook"}})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if !strings.HasPrefix(text, tools.Framing) || !strings.Contains(text, "id: outlook:AAMk1") || !strings.Contains(text, "Subject: Your order shipped") {
		t.Errorf("list_mail:\n%s", text)
	}
	// Google is not configured: its tools answer, without a request.
	res, err = cs.CallTool(ctx, &mcp.CallToolParams{Name: "agenda"})
	if err != nil {
		t.Fatal(err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; text != "Error: google-calendar is not configured" {
		t.Errorf("agenda: %q", text)
	}
	for _, p := range up.paths {
		if strings.Contains(p, "google") {
			t.Errorf("unconfigured provider requested: %s", p)
		}
	}

	// Each call wrote an audit line, and the metrics saw the calls and the
	// two refused requests.
	if n := strings.Count(audit.String(), "\n"); n != 2 || !strings.Contains(audit.String(), `"tool":"list_mail"`) {
		t.Errorf("audit:\n%s", audit.String())
	}
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`mail_tool_calls_total{tool="list_mail",result="ok"} 1`,
		`mail_tool_calls_total{tool="agenda",result="error"} 1`,
		`mail_auth_failures_total{status="401"} 1`,
		`mail_auth_failures_total{status="403"} 1`,
		`mail_token_refresh_total{provider="outlook",result="ok"} 1`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
}

// BRD: FR-OBS-1
func TestHealthNeedsNoTokenAndRevealsNothing(t *testing.T) {
	vars := env(t)
	cfg, err := config.Load(func(k string) string { return vars[k] }, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler(cfg, &http.Client{Transport: &fakeUpstream{}}, slog.New(slog.DiscardHandler), metrics.New(cfg.Policy, io.Discard)))
	defer srv.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/health", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != `{"status":"ok"}` {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
}

func TestRunServesUntilCancelled(t *testing.T) {
	vars := env(t)
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, func(k string) string { return vars[k] }, slog.New(slog.DiscardHandler), io.Discard, ready)
	}()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("run returned early: %v", err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+MCPPath, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d", resp.StatusCode)
	}
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+vars["METRICS_ADDR"]+"/metrics", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("metrics status %d", resp.StatusCode)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run: %v", err)
	}
}

func TestRunRefusesBadConfiguration(t *testing.T) {
	if err := run(context.Background(), func(string) string { return "" }, slog.New(slog.DiscardHandler), io.Discard, nil); err == nil {
		t.Error("started without configuration")
	}
	vars := env(t)
	vars["LISTEN_ADDR"] = "127.0.0.1:99999"
	if err := run(context.Background(), func(k string) string { return vars[k] }, slog.New(slog.DiscardHandler), io.Discard, nil); err == nil {
		t.Error("started on an invalid address")
	}
}
