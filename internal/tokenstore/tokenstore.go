// Package tokenstore keeps each provider's refresh token, seeded from the
// environment and rotated into STATE_PATH/tokens.json, and caches access
// tokens in memory.
package tokenstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/provider"
)

// FileName is the state file inside STATE_PATH.
const FileName = "tokens.json"

// An access token is refreshed this long before it expires.
const expirySkew = 60 * time.Second

const fileVersion = 1

// Grant describes one refresh token and how to redeem it.
type Grant struct {
	Name         string // the token's provider label: "outlook" or "google"
	TokenURL     string
	ClientID     string
	ClientSecret string // empty for a public client
	Scope        string
	Seed         string // the refresh token from the environment
}

// Recorder counts refreshes by result: ok, error or invalid_grant.
type Recorder interface {
	TokenRefresh(provider, result string)
}

// Store holds every configured token. Gmail and Google Calendar share the
// "google" entry, and with it one lock and one invalid_grant state.
type Store struct {
	dir     string
	client  *http.Client
	rec     Recorder
	log     *slog.Logger
	now     func() time.Time
	entries map[string]*entry

	persistMu sync.Mutex
	persisted map[string]fileEntry
}

type entry struct {
	grant    Grant
	seedHash string

	// mu serialises refreshes, so concurrent callers cause one.
	mu      sync.Mutex
	refresh string
	access  string
	expires time.Time
	invalid bool
	dirty   bool // a rotated token not yet written
}

type stateFile struct {
	Version int                  `json:"version"`
	Tokens  map[string]fileEntry `json:"tokens"`
}

type fileEntry struct {
	SeedSHA256   string `json:"seed_sha256"`
	RefreshToken string `json:"refresh_token"`
	InvalidGrant bool   `json:"invalid_grant,omitempty"`
}

// New loads the state file in dir. An unreadable or corrupt file is logged
// and the seeds are used; it never fails startup.
func New(dir string, grants []Grant, client *http.Client, rec Recorder, log *slog.Logger) *Store {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Store{
		dir:       dir,
		client:    client,
		rec:       rec,
		log:       log,
		now:       time.Now,
		entries:   map[string]*entry{},
		persisted: map[string]fileEntry{},
	}
	saved := s.load()
	for _, g := range grants {
		e := &entry{grant: g, seedHash: hash(g.Seed), refresh: g.Seed}
		if fe, ok := saved[g.Name]; ok && fe.SeedSHA256 == e.seedHash {
			e.refresh, e.invalid = fe.RefreshToken, fe.InvalidGrant
		}
		s.entries[g.Name] = e
		s.persisted[g.Name] = fileEntry{SeedSHA256: e.seedHash, RefreshToken: e.refresh, InvalidGrant: e.invalid}
	}
	return s
}

func (s *Store) load() map[string]fileEntry {
	b, err := os.ReadFile(filepath.Join(s.dir, FileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		s.log.Error("token state unreadable; using the seeds", "file", FileName)
		return nil
	}
	var f stateFile
	if err := json.Unmarshal(b, &f); err != nil || f.Version != fileVersion || f.Tokens == nil || !wellFormed(f.Tokens) {
		s.log.Error("token state corrupt; using the seeds", "file", FileName)
		return nil
	}
	return f.Tokens
}

// wellFormed reports whether every entry holds what persist always writes:
// a SHA-256 seed hash and a refresh token.
func wellFormed(tokens map[string]fileEntry) bool {
	for _, fe := range tokens {
		if _, err := hex.DecodeString(fe.SeedSHA256); err != nil || len(fe.SeedSHA256) != 2*sha256.Size || fe.RefreshToken == "" {
			return false
		}
	}
	return true
}

func hash(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(h[:])
}

// For returns the token source of one grant.
func (s *Store) For(name string) provider.Tokens {
	return &source{s: s, name: name}
}

type source struct {
	s    *Store
	name string
}

func (t *source) Token(ctx context.Context) (string, error) {
	return t.s.token(ctx, t.name, "", false)
}

func (t *source) Refresh(ctx context.Context, stale string) (string, error) {
	return t.s.token(ctx, t.name, stale, true)
}

// ExpiredError is returned once a grant's refresh token was refused with
// invalid_grant, until the seed changes and the server restarts.
type ExpiredError struct{ Provider string }

func (e *ExpiredError) Error() string {
	return e.Provider + " authorization expired; reseed the refresh token"
}

func (s *Store) token(ctx context.Context, name, stale string, force bool) (string, error) {
	e := s.entries[name]
	if e == nil {
		return "", fmt.Errorf("%s has no credentials", name)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.invalid {
		// A quarantine not yet on disk is written before anything else, so
		// a restart cannot forget it; until then calls still fail closed.
		if e.dirty {
			if err := s.persist(name, e); err == nil {
				e.dirty = false
			}
		}
		return "", &ExpiredError{Provider: name}
	}
	fresh := e.access != "" && s.now().Before(e.expires.Add(-expirySkew))
	if fresh && (!force || e.access != stale) {
		// A rotated token still only in memory is written before any cached
		// answer; if the write fails again, the token in memory still serves.
		if e.dirty {
			if err := s.persist(name, e); err == nil {
				e.dirty = false
			}
		}
		return e.access, nil
	}
	return s.redeem(ctx, e)
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

// redeem exchanges the refresh token; e.mu is held.
func (s *Store) redeem(ctx context.Context, e *entry) (string, error) {
	name := e.grant.Name
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {e.refresh},
		"client_id":     {e.grant.ClientID},
	}
	if e.grant.ClientSecret != "" {
		form.Set("client_secret", e.grant.ClientSecret)
	}
	if e.grant.Scope != "" {
		form.Set("scope", e.grant.Scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.grant.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", s.failed(name, fmt.Errorf("%s token refresh could not be built", name))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", s.failed(name, fmt.Errorf("%s token refresh failed: %w", name, ctx.Err()))
		}
		return "", s.failed(name, fmt.Errorf("%s token refresh failed", name))
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := provider.ReadBody(resp.Body)
	if err != nil {
		return "", s.failed(name, fmt.Errorf("%s token refresh: %w", name, err))
	}
	// A reply that does not decode is a failure whatever its status:
	// Unmarshal can fill fields before it finds the error.
	var tr tokenResponse
	decodeErr := json.Unmarshal(body, &tr)
	// invalid_grant stops the token whatever status carries it.
	if decodeErr == nil && tr.Error == "invalid_grant" {
		e.invalid = true
		s.count(name, "invalid_grant")
		s.log.Error("refresh token refused; reseed it", "provider", name)
		if err := s.persist(name, e); err != nil {
			e.dirty = true
			s.log.Error("persisting token state failed", "provider", name)
		}
		return "", &ExpiredError{Provider: name}
	}
	if resp.StatusCode != http.StatusOK {
		return "", s.failed(name, fmt.Errorf("%s token refresh failed (%d)", name, resp.StatusCode))
	}
	if decodeErr != nil {
		return "", s.failed(name, fmt.Errorf("%s token refresh returned malformed JSON", name))
	}
	if tr.AccessToken == "" {
		return "", s.failed(name, fmt.Errorf("%s token refresh returned no access token", name))
	}

	result := "ok"
	if tr.RefreshToken != "" && tr.RefreshToken != e.refresh {
		e.refresh, e.dirty = tr.RefreshToken, true
	}
	// The rotated token is written before the access token is used; a
	// failed write keeps it in memory and is retried on the next refresh.
	if e.dirty {
		if err := s.persist(name, e); err != nil {
			s.log.Error("persisting the rotated refresh token failed", "provider", name)
			result = "error"
		} else {
			e.dirty = false
		}
	}
	expiresIn := time.Duration(tr.ExpiresIn) * time.Second
	if expiresIn <= 0 {
		expiresIn = time.Hour
	}
	e.access, e.expires = tr.AccessToken, s.now().Add(expiresIn)
	s.count(name, result)
	return e.access, nil
}

func (s *Store) failed(name string, err error) error {
	s.count(name, "error")
	return err
}

func (s *Store) count(name, result string) {
	if s.rec != nil {
		s.rec.TokenRefresh(name, result)
	}
}

// persist writes the whole state with e's current values; e.mu is held.
// Only refresh tokens and seed hashes are written, never access tokens.
func (s *Store) persist(name string, e *entry) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.persisted[name] = fileEntry{SeedSHA256: e.seedHash, RefreshToken: e.refresh, InvalidGrant: e.invalid}
	b, err := json.Marshal(stateFile{Version: fileVersion, Tokens: s.persisted})
	if err != nil {
		return err
	}
	return writeFile(s.dir, b)
}

// beforeRename lets a test interrupt a write between fsync and rename.
var beforeRename = func() error { return nil }

// writeFile replaces FileName atomically: a 0600 temporary file in the same
// directory, fsync, then rename.
func writeFile(dir string, data []byte) (err error) {
	f, err := os.CreateTemp(dir, FileName+".tmp-*")
	if err != nil {
		return errors.New("creating the temporary file failed")
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp) // #nosec G703 -- a name CreateTemp returned inside STATE_PATH
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return errors.New("setting the file mode failed")
	}
	if _, err := f.Write(data); err != nil {
		return errors.New("writing the temporary file failed")
	}
	if err := f.Sync(); err != nil {
		return errors.New("syncing the temporary file failed")
	}
	if err := f.Close(); err != nil {
		return errors.New("closing the temporary file failed")
	}
	if err := beforeRename(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, FileName)); err != nil { // #nosec G703 -- both paths inside STATE_PATH
		return errors.New("renaming the temporary file failed")
	}
	if d, err := os.Open(filepath.Clean(dir)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// CheckDir reports whether dir is an existing directory the store can
// write to, by creating and removing a temporary file as a write would.
func CheckDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return errors.New("not an existing directory")
	}
	if !info.IsDir() {
		return errors.New("not a directory")
	}
	f, err := os.CreateTemp(dir, FileName+".tmp-*")
	if err != nil {
		return errors.New("not writable")
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name) // #nosec G703 -- a name CreateTemp returned inside dir
}
