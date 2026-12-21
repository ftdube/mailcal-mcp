package tokenstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// idp is a fake token endpoint.
type idp struct {
	srv   *httptest.Server
	hits  atomic.Int32
	mu    sync.Mutex
	forms []map[string]string
	mode  string // "", "rotate", "invalid_grant", "500", "empty", "slow"
	n     atomic.Int32
}

func newIDP(t *testing.T) *idp {
	t.Helper()
	f := &idp{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		_ = r.ParseForm()
		form := map[string]string{}
		for k := range r.PostForm {
			form[k] = r.PostForm.Get(k)
		}
		f.mu.Lock()
		f.forms = append(f.forms, form)
		mode := f.mode
		f.mu.Unlock()
		n := f.n.Add(1)
		switch mode {
		case "invalid_grant":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"CANARY-DESC"}`)
			return
		case "500":
			http.Error(w, "CANARY-BODY", http.StatusInternalServerError)
			return
		case "invalid_grant-200":
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		case "truncated":
			_, _ = io.WriteString(w, `{"access_token":"partial"`)
			return
		case "truncated-400":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"`)
			return
		case "empty":
			_, _ = io.WriteString(w, `{"expires_in":3600}`)
			return
		case "slow":
			time.Sleep(50 * time.Millisecond)
		}
		resp := map[string]any{"access_token": "access-" + string(rune('0'+n)), "expires_in": 3600}
		if mode == "rotate" {
			resp["refresh_token"] = "rotated-" + string(rune('0'+n))
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *idp) set(mode string) {
	f.mu.Lock()
	f.mode = mode
	f.mu.Unlock()
}

func (f *idp) last() map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.forms) == 0 {
		return nil
	}
	return f.forms[len(f.forms)-1]
}

type recorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *recorder) TokenRefresh(p, result string) {
	r.mu.Lock()
	r.seen = append(r.seen, p+"="+result)
	r.mu.Unlock()
}

func (r *recorder) count(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, v := range r.seen {
		if v == s {
			n++
		}
	}
	return n
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type harness struct {
	dir   string
	idp   *idp
	rec   *recorder
	clock *clock
	log   *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return &harness{dir: t.TempDir(), idp: newIDP(t), rec: &recorder{}, clock: &clock{t: time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)}, log: &bytes.Buffer{}}
}

func (h *harness) grant(name, seed string) Grant {
	return Grant{Name: name, TokenURL: h.idp.srv.URL, ClientID: "cid-" + name, Scope: "scope-" + name, Seed: seed}
}

func (h *harness) store(grants ...Grant) *Store {
	s := New(h.dir, grants, h.idp.srv.Client(), h.rec, slog.New(slog.NewTextHandler(h.log, nil)))
	s.now = h.clock.now
	return s
}

func (h *harness) file(t *testing.T) stateFile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	var f stateFile
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

var ctx = context.Background()

// BRD: FR-TOK-1
func TestSeedFromEnvironment(t *testing.T) {
	h := newHarness(t)
	s := h.store(h.grant("outlook", "seed-ms"), h.grant("google", "seed-g"))
	if _, err := s.For("outlook").Token(ctx); err != nil {
		t.Fatal(err)
	}
	if f := h.idp.last(); f["refresh_token"] != "seed-ms" || f["grant_type"] != "refresh_token" || f["client_id"] != "cid-outlook" || f["scope"] != "scope-outlook" {
		t.Errorf("form %v", f)
	}
	if _, err := s.For("google").Token(ctx); err != nil || h.idp.last()["refresh_token"] != "seed-g" {
		t.Errorf("google: %v %v", err, h.idp.last())
	}
	if _, err := s.For("other").Token(ctx); err == nil {
		t.Error("an unconfigured provider returned a token")
	}
}

// BRD: FR-TOK-2
func TestRotatedTokenIsPersistedBeforeUse(t *testing.T) {
	h := newHarness(t)
	h.idp.set("rotate")
	s := h.store(h.grant("outlook", "seed"))
	if _, err := s.For("outlook").Token(ctx); err != nil {
		t.Fatal(err)
	}
	if got := h.file(t).Tokens["outlook"].RefreshToken; got != "rotated-1" {
		t.Errorf("file holds %q", got)
	}
	h.clock.add(2 * time.Hour)
	if _, err := s.For("outlook").Token(ctx); err != nil || h.idp.last()["refresh_token"] != "rotated-1" {
		t.Errorf("next refresh used %v: %v", h.idp.last(), err)
	}
	if h.rec.count("outlook=ok") != 2 {
		t.Errorf("counts %v", h.rec.seen)
	}
}

// BRD: FR-TOK-3
func TestAtomicWrite(t *testing.T) {
	h := newHarness(t)
	h.idp.set("rotate")
	s := h.store(h.grant("outlook", "seed"))
	if _, err := s.For("outlook").Token(ctx); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(h.dir, FileName))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v: %v", info.Mode().Perm(), err)
	}
	before, _ := os.ReadFile(filepath.Join(h.dir, FileName))

	beforeRename = func() error { return errors.New("interrupted") }
	defer func() { beforeRename = func() error { return nil } }()
	h.clock.add(2 * time.Hour)
	if _, err := s.For("outlook").Token(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(h.dir, FileName))
	if !bytes.Equal(before, after) {
		t.Error("an interrupted write changed the file")
	}
	entries, _ := os.ReadDir(h.dir)
	if len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

// BRD: FR-TOK-4
func TestSeedHashReseeds(t *testing.T) {
	h := newHarness(t)
	h.idp.set("rotate")
	if _, err := h.store(h.grant("outlook", "seed-1")).For("outlook").Token(ctx); err != nil {
		t.Fatal(err)
	}
	if got := h.file(t).Tokens["outlook"].SeedSHA256; got != hash("seed-1") || len(got) != 64 {
		t.Errorf("seed hash %q", got)
	}
	h.idp.set("")

	// Unchanged seed: the rotated token is used.
	if _, err := h.store(h.grant("outlook", "seed-1")).For("outlook").Token(ctx); err != nil || h.idp.last()["refresh_token"] != "rotated-1" {
		t.Errorf("unchanged seed used %v: %v", h.idp.last(), err)
	}
	// Changed seed: it replaces the persisted token.
	if _, err := h.store(h.grant("outlook", "seed-2")).For("outlook").Token(ctx); err != nil || h.idp.last()["refresh_token"] != "seed-2" {
		t.Errorf("new seed used %v: %v", h.idp.last(), err)
	}
}

// BRD: FR-TOK-5
func TestAccessTokenCachedUntilSixtySecondsBeforeExpiry(t *testing.T) {
	h := newHarness(t)
	h.idp.set("rotate")
	src := h.store(h.grant("outlook", "seed")).For("outlook")
	first, err := src.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.clock.add(time.Hour - 61*time.Second)
	if tok, _ := src.Token(ctx); tok != first || h.idp.hits.Load() != 1 {
		t.Errorf("refreshed inside the window: %d hits", h.idp.hits.Load())
	}
	h.clock.add(2 * time.Second)
	if tok, _ := src.Token(ctx); tok == first || h.idp.hits.Load() != 2 {
		t.Errorf("not refreshed after the window: %d hits", h.idp.hits.Load())
	}
	b, _ := os.ReadFile(filepath.Join(h.dir, FileName))
	if strings.Contains(string(b), "access-") {
		t.Errorf("access token persisted: %s", b)
	}
}

// BRD: FR-TOK-6
func TestConcurrentCallsRefreshOnce(t *testing.T) {
	h := newHarness(t)
	h.idp.set("slow")
	s := h.store(h.grant("google", "seed"))
	gmail, calendar := s.For("google"), s.For("google")
	var wg sync.WaitGroup
	for i := range 20 {
		src := gmail
		if i%2 == 1 {
			src = calendar
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := src.Token(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if h.idp.hits.Load() != 1 {
		t.Errorf("%d refreshes", h.idp.hits.Load())
	}
}

func TestRefreshAfterUnauthorized(t *testing.T) {
	h := newHarness(t)
	src := h.store(h.grant("outlook", "seed")).For("outlook")
	stale, _ := src.Token(ctx)
	fresh, err := src.Refresh(ctx, stale)
	if err != nil || fresh == stale || h.idp.hits.Load() != 2 {
		t.Fatalf("forced refresh: %q %v, %d hits", fresh, err, h.idp.hits.Load())
	}
	// A caller still holding the stale token gets the fresh one, no request.
	if again, _ := src.Refresh(ctx, stale); again != fresh || h.idp.hits.Load() != 2 {
		t.Errorf("second caller refreshed again: %d hits", h.idp.hits.Load())
	}
}

// BRD: FR-TOK-8
func TestCorruptStateFallsBackToSeed(t *testing.T) {
	for name, content := range map[string]string{ // #nosec G101 -- corrupt state fixtures, no credential
		"truncated":     `{"version":1,"tokens":{"outlook":{"seed_sha`,
		"wrong version": `{"version":9,"tokens":{}}`,
		"no tokens":     `{"version":1}`,
		"null tokens":   `{"version":1,"tokens":null}`,
		"no seed hash":  `{"version":1,"tokens":{"outlook":{"refresh_token":"r"}}}`,
		"short hash":    `{"version":1,"tokens":{"outlook":{"seed_sha256":"ab","refresh_token":"r"}}}`,
		"no token":      `{"version":1,"tokens":{"outlook":{"seed_sha256":"` + hash("seed") + `"}}}`,
	} {
		h := newHarness(t)
		if err := os.WriteFile(filepath.Join(h.dir, FileName), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := h.store(h.grant("outlook", "seed")).For("outlook").Token(ctx); err != nil || h.idp.last()["refresh_token"] != "seed" {
			t.Errorf("%s: %v %v", name, err, h.idp.last())
		}
		if !strings.Contains(h.log.String(), "level=ERROR") {
			t.Errorf("%s: not logged: %s", name, h.log)
		}
	}

	h := newHarness(t)
	if err := os.Mkdir(filepath.Join(h.dir, FileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store(h.grant("outlook", "seed")).For("outlook").Token(ctx); err != nil || !strings.Contains(h.log.String(), "unreadable") {
		t.Errorf("unreadable: %v %s", err, h.log)
	}
}

// BRD: FR-TOK-9
func TestPersistFailureKeepsTokenInMemory(t *testing.T) {
	h := newHarness(t)
	h.idp.set("rotate")
	s := h.store(h.grant("outlook", "seed"))
	if err := os.Chmod(h.dir, 0o500); err != nil { // #nosec G302 -- a directory made read-only on purpose
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(h.dir, 0o700) }() // #nosec G302 -- restoring a test directory
	if _, err := s.For("outlook").Token(ctx); err != nil {
		t.Fatalf("a failed write failed the call: %v", err)
	}
	if h.rec.count("outlook=error") != 1 || !strings.Contains(h.log.String(), "persisting the rotated refresh token failed") {
		t.Errorf("counts %v, log %s", h.rec.seen, h.log)
	}

	// A cached answer retries the write first, and still serves while it
	// fails.
	if _, err := s.For("outlook").Token(ctx); err != nil || h.idp.hits.Load() != 1 {
		t.Fatalf("cached call: %v, %d hits", err, h.idp.hits.Load())
	}
	if _, err := os.Stat(filepath.Join(h.dir, FileName)); err == nil {
		t.Fatal("written into a read-only directory")
	}

	// The next refresh uses the rotated token from memory and retries the
	// write.
	if err := os.Chmod(h.dir, 0o700); err != nil { // #nosec G302 -- restoring a test directory
		t.Fatal(err)
	}
	h.idp.set("")
	h.clock.add(2 * time.Hour)
	if _, err := s.For("outlook").Token(ctx); err != nil || h.idp.last()["refresh_token"] != "rotated-1" {
		t.Fatalf("second refresh: %v %v", err, h.idp.last())
	}
	if got := h.file(t).Tokens["outlook"].RefreshToken; got != "rotated-1" || h.rec.count("outlook=ok") != 1 {
		t.Errorf("file %q, counts %v", got, h.rec.seen)
	}
}

// BRD: FR-TOK-10
func TestInvalidGrantStopsRefreshesUntilReseed(t *testing.T) {
	h := newHarness(t)
	h.idp.set("invalid_grant")
	s := h.store(h.grant("google", "seed"))
	gmail, calendar := s.For("google"), s.For("google")
	_, err := gmail.Token(ctx)
	var expired *ExpiredError
	if !errors.As(err, &expired) || err.Error() != "google authorization expired; reseed the refresh token" {
		t.Fatalf("err %v", err)
	}
	for _, src := range []interface {
		Token(context.Context) (string, error)
	}{gmail, calendar, calendar} {
		if _, err := src.Token(ctx); !errors.As(err, &expired) {
			t.Errorf("err %v", err)
		}
	}
	if _, err := calendar.Refresh(ctx, ""); !errors.As(err, &expired) {
		t.Errorf("refresh err %v", err)
	}
	if h.idp.hits.Load() != 1 || h.rec.count("google=invalid_grant") != 1 {
		t.Errorf("hits %d, counts %v", h.idp.hits.Load(), h.rec.seen)
	}
	if strings.Contains(h.log.String(), "CANARY") {
		t.Errorf("log holds the error body: %s", h.log)
	}

	// A quarantine that could not be written is retried before the next
	// call is answered, and survives a restart once written.
	h2 := newHarness(t)
	h2.idp.set("invalid_grant")
	s2 := h2.store(h2.grant("google", "seed"))
	if err := os.Chmod(h2.dir, 0o500); err != nil { // #nosec G302 -- a directory made read-only on purpose
		t.Fatal(err)
	}
	if _, err := s2.For("google").Token(ctx); !errors.As(err, &expired) {
		t.Fatalf("err %v", err)
	}
	if _, err := os.Stat(filepath.Join(h2.dir, FileName)); err == nil {
		t.Fatal("written into a read-only directory")
	}
	if err := os.Chmod(h2.dir, 0o700); err != nil { // #nosec G302 -- restoring a test directory
		t.Fatal(err)
	}
	if _, err := s2.For("google").Token(ctx); !errors.As(err, &expired) || !h2.file(t).Tokens["google"].InvalidGrant || h2.idp.hits.Load() != 1 {
		t.Errorf("quarantine not persisted on retry: %v, %d hits", err, h2.idp.hits.Load())
	}
	h2.idp.set("")
	if _, err := h2.store(h2.grant("google", "seed")).For("google").Token(ctx); !errors.As(err, &expired) || h2.idp.hits.Load() != 1 {
		t.Errorf("restart forgot the quarantine: %v", err)
	}

	// A restart with the same seed stays stopped; a new seed restores it.
	h.idp.set("")
	if _, err := h.store(h.grant("google", "seed")).For("google").Token(ctx); !errors.As(err, &expired) || h.idp.hits.Load() != 1 {
		t.Errorf("same seed: %v, %d hits", err, h.idp.hits.Load())
	}
	if _, err := h.store(h.grant("google", "seed-2")).For("google").Token(ctx); err != nil {
		t.Errorf("new seed: %v", err)
	}
}

func TestInvalidGrantOnSuccessStatusStillStops(t *testing.T) {
	h := newHarness(t)
	h.idp.set("invalid_grant-200")
	src := h.store(h.grant("outlook", "seed")).For("outlook")
	var expired *ExpiredError
	for range 2 {
		if _, err := src.Token(ctx); !errors.As(err, &expired) {
			t.Fatalf("err %v", err)
		}
	}
	if h.idp.hits.Load() != 1 || h.rec.count("outlook=invalid_grant") != 1 || !h.file(t).Tokens["outlook"].InvalidGrant {
		t.Errorf("hits %d, counts %v", h.idp.hits.Load(), h.rec.seen)
	}
}

func TestRefreshFailures(t *testing.T) {
	h := newHarness(t)
	src := h.store(h.grant("outlook", "seed")).For("outlook")
	for mode, want := range map[string]string{"500": "outlook token refresh failed (500)", "empty": "outlook token refresh returned no access token",
		"truncated": "outlook token refresh returned malformed JSON", "truncated-400": "outlook token refresh failed (400)"} {
		h.idp.set(mode)
		if _, err := src.Token(ctx); err == nil || err.Error() != want {
			t.Errorf("%s: %v", mode, err)
		}
	}
	if h.rec.count("outlook=error") != 4 || h.rec.count("outlook=invalid_grant") != 0 {
		t.Errorf("counts %v", h.rec.seen)
	}

	g := h.grant("outlook", "seed")
	g.TokenURL = "http://127.0.0.1:1/token"
	s := New(h.dir, []Grant{g}, http.DefaultClient, nil, nil)
	if _, err := s.For("outlook").Token(ctx); err == nil || err.Error() != "outlook token refresh failed" {
		t.Errorf("unreachable: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.For("outlook").Token(cancelled); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	g.TokenURL = "::"
	if _, err := New(h.dir, []Grant{g}, http.DefaultClient, nil, nil).For("outlook").Token(ctx); err == nil {
		t.Error("a malformed token URL succeeded")
	}
}

func TestClientSecretSentWhenSet(t *testing.T) {
	h := newHarness(t)
	g := h.grant("google", "seed")
	g.ClientSecret = "cs"
	if _, err := h.store(g).For("google").Token(ctx); err != nil || h.idp.last()["client_secret"] != "cs" {
		t.Errorf("%v %v", err, h.idp.last())
	}
	if _, err := h.store(h.grant("outlook", "seed")).For("outlook").Token(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.idp.last()["client_secret"]; ok {
		t.Error("a public client sent a secret")
	}
}

func TestCheckDir(t *testing.T) {
	dir := t.TempDir()
	if err := CheckDir(dir); err != nil {
		t.Errorf("writable: %v", err)
	}
	if err := CheckDir(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing accepted")
	}
	file := filepath.Join(dir, "f")
	_ = os.WriteFile(file, nil, 0o600)
	if err := CheckDir(file); err == nil {
		t.Error("a file accepted")
	}
	ro := filepath.Join(dir, "ro")
	_ = os.Mkdir(ro, 0o500)
	if err := CheckDir(ro); err == nil {
		t.Error("read-only accepted")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("left behind: %v", entries)
	}
}
