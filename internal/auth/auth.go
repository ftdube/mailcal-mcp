package auth

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// MetadataPath is where the protected-resource metadata is served.
const MetadataPath = "/.well-known/oauth-protected-resource"

// HealthPath is the unauthenticated liveness path.
const HealthPath = "/health"

// clockSkew is the leeway on exp, nbf and iat.
const clockSkew = 30 * time.Second

// Settings are the validated values auth needs from the configuration.
type Settings struct {
	Issuer          string // OIDC_ISSUER, compared exactly
	ClientID        string // MCP_CLIENT_ID, required in aud
	BaseURL         string // MCP_BASE_URL, no trailing slash
	AllowedSubjects []string
}

// Recorder counts rejected requests by status: 401 or 403.
type Recorder interface {
	AuthFailure(status int)
}

// Guard validates Bearer tokens in front of a handler.
type Guard struct {
	settings Settings
	keys     *Keys
	log      *slog.Logger
	parser   *jwt.Parser
	now      func() time.Time
	rec      Recorder
}

// SetRecorder makes the guard count its rejections in rec; until it is
// called, they are not counted.
func (g *Guard) SetRecorder(rec Recorder) { g.rec = rec }

func (g *Guard) count(status int) {
	if g.rec != nil {
		g.rec.AuthFailure(status)
	}
}

// NewGuard returns a guard using keys for signature checks.
func NewGuard(s Settings, keys *Keys, log *slog.Logger) *Guard {
	g := &Guard{settings: s, keys: keys, log: log, now: time.Now}
	g.parser = jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithAudience(s.ClientID),
		jwt.WithIssuer(s.Issuer),
		jwt.WithLeeway(clockSkew),
		jwt.WithIssuedAt(),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(func() time.Time { return g.now() }),
	)
	return g
}

// Wrap serves the public paths itself (health is next's) and requires a
// valid token for every other path.
func (g *Guard) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case HealthPath:
			next.ServeHTTP(w, r)
			return
		case MetadataPath:
			g.metadata(w, r)
			return
		}
		header := r.Header.Get("Authorization")
		scheme, token, ok := strings.Cut(header, " ")
		if header == "" || !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t") {
			g.fail(w, r, header != "", http.StatusUnauthorized, "missing or not a bearer token", `{"error":"unauthorized"}`)
			return
		}
		sub, err := g.validate(r, token)
		if err != nil {
			g.fail(w, r, true, http.StatusUnauthorized, "invalid token", `{"error":"invalid token"}`)
			return
		}
		if sub == "" || !slices.Contains(g.settings.AllowedSubjects, sub) {
			// The subject comes from a token the identity provider signed,
			// so it is the operator's data, not the caller's.
			g.log.Warn("forbidden subject", "path", r.URL.Path, "sub", sub)
			g.count(http.StatusForbidden)
			writeJSON(w, http.StatusForbidden, `{"error":"forbidden"}`)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// validate checks the token and returns its subject, "" when it has none.
// A sub claim that is present but not a string makes the token invalid.
func (g *Guard) validate(r *http.Request, raw string) (string, error) {
	claims := jwt.MapClaims{}
	_, err := g.parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New("no key id")
		}
		return g.keys.Key(r.Context(), kid)
	})
	if err != nil {
		return "", err
	}
	v, present := claims["sub"]
	if !present {
		return "", nil
	}
	sub, ok := v.(string)
	if !ok {
		return "", errors.New("sub is not a string")
	}
	return sub, nil
}

// fail answers 401 and logs the path and whether a header was present,
// never a byte of the header, the token or why it failed.
func (g *Guard) fail(w http.ResponseWriter, r *http.Request, headerPresent bool, status int, msg, body string) {
	g.log.Warn("authentication failed", "path", r.URL.Path, "authorization_header", headerPresent, "result", msg)
	g.count(status)
	w.Header().Set("WWW-Authenticate", `Bearer realm="`+g.settings.BaseURL+`", resource_metadata="`+g.settings.BaseURL+MetadataPath+`"`)
	writeJSON(w, status, body)
}

func (g *Guard) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, `{"error":"method not allowed"}`)
		return
	}
	body, err := json.Marshal(struct {
		Resource               string   `json:"resource"`
		AuthorizationServers   []string `json:"authorization_servers"`
		BearerMethodsSupported []string `json:"bearer_methods_supported"`
	}{g.settings.BaseURL, []string{g.settings.Issuer}, []string{"header"}})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, `{"error":"internal"}`)
		return
	}
	writeJSON(w, http.StatusOK, string(body))
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
