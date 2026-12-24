// Package config reads and validates the environment at startup. Every
// problem is reported, each naming its variable, and any one stops startup.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ftdube/mailcal-mcp/internal/policy"
	"github.com/ftdube/mailcal-mcp/internal/tokenstore"
)

// Config is the validated environment.
type Config struct {
	OIDCIssuer      string
	OIDCJWKSURI     string
	MCPClientID     string
	MCPBaseURL      string
	AllowedSubjects []string
	Policy          *policy.Policy
	StatePath       string
	ListenAddr      string
	MetricsAddr     string
	Location        *time.Location

	Microsoft *Microsoft // nil when not configured
	Google    *Google    // nil when not configured
}

// Microsoft holds the Outlook.com credentials.
type Microsoft struct {
	ClientID     string
	RefreshToken string
}

// Google holds the Gmail and Google Calendar credentials.
type Google struct {
	ClientID     string
	ClientSecret string
	RefreshToken string
}

var known = []string{
	"OIDC_ISSUER", "OIDC_JWKS_URI", "MCP_CLIENT_ID", "MCP_BASE_URL", "ALLOWED_SUBJECTS", "POLICY_PATH",
	"STATE_PATH", "MS_CLIENT_ID", "MS_REFRESH_TOKEN", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
	"GOOGLE_REFRESH_TOKEN", "LISTEN_ADDR", "METRICS_ADDR", "TZ",
}

// Load validates the environment read through getenv (os.Getenv in
// production) and logs what is configured, never a secret's value.
func Load(getenv func(string) string, log *slog.Logger) (*Config, error) {
	var errs []error
	fail := func(name, format string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", name, fmt.Sprintf(format, a...)))
	}
	get := func(name string) string { return strings.TrimSpace(getenv(name)) }
	required := func(name string) string {
		v := get(name)
		if v == "" {
			fail(name, "required")
		}
		return v
	}

	c := &Config{
		OIDCIssuer:  required("OIDC_ISSUER"),
		OIDCJWKSURI: required("OIDC_JWKS_URI"),
		MCPClientID: required("MCP_CLIENT_ID"),
		MCPBaseURL:  required("MCP_BASE_URL"),
	}
	// Identifiers are used as written, so they are validated untrimmed: a
	// stray space is an error, not something to correct silently.
	if c.OIDCIssuer != "" {
		c.OIDCIssuer = getenv("OIDC_ISSUER")
	}
	if c.MCPBaseURL != "" {
		c.MCPBaseURL = getenv("MCP_BASE_URL")
	}

	if c.OIDCIssuer != "" {
		if err := identifierURL(c.OIDCIssuer); err != nil {
			fail("OIDC_ISSUER", "%v", err)
		}
	}
	if c.OIDCJWKSURI != "" {
		if err := jwksURL(c.OIDCJWKSURI); err != nil {
			fail("OIDC_JWKS_URI", "%v", err)
		}
	}
	if c.MCPBaseURL != "" {
		if err := identifierURL(c.MCPBaseURL); err != nil {
			fail("MCP_BASE_URL", "%v", err)
		} else if strings.HasSuffix(c.MCPBaseURL, "/") {
			fail("MCP_BASE_URL", "must not end with a slash")
		}
	}

	if get("ALLOWED_SUBJECTS") == "" {
		fail("ALLOWED_SUBJECTS", "required")
	} else if c.AllowedSubjects = Subjects(getenv("ALLOWED_SUBJECTS")); len(c.AllowedSubjects) == 0 {
		fail("ALLOWED_SUBJECTS", "names no subject")
	}

	if path := required("POLICY_PATH"); path != "" {
		p, err := policy.Load(path, log)
		if err != nil {
			fail("POLICY_PATH", "%v", err)
		}
		c.Policy = p
	}

	c.StatePath = withDefault(get("STATE_PATH"), "/state")
	if err := tokenstore.CheckDir(c.StatePath); err != nil {
		fail("STATE_PATH", "%v", err)
	}

	c.ListenAddr = withDefault(get("LISTEN_ADDR"), ":8000")
	c.MetricsAddr = withDefault(get("METRICS_ADDR"), ":9090")
	listenPort, err := port(c.ListenAddr)
	if err != nil {
		fail("LISTEN_ADDR", "%v", err)
	}
	metricsPort, err := port(c.MetricsAddr)
	if err != nil {
		fail("METRICS_ADDR", "%v", err)
	} else if listenPort != 0 && metricsPort == listenPort {
		fail("METRICS_ADDR", "port %d is also LISTEN_ADDR's", metricsPort)
	}

	c.Location = time.UTC
	if tz := get("TZ"); tz != "" {
		if loc, err := time.LoadLocation(tz); err != nil || tz == "Local" {
			fail("TZ", "not an IANA time zone")
		} else {
			c.Location = loc
		}
	}

	if set, ok := group(get, fail, "MS_CLIENT_ID", "MS_REFRESH_TOKEN"); ok {
		c.Microsoft = &Microsoft{ClientID: set[0], RefreshToken: set[1]}
	}
	if set, ok := group(get, fail, "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REFRESH_TOKEN"); ok {
		c.Google = &Google{ClientID: set[0], ClientSecret: set[1], RefreshToken: set[2]}
	}
	if get("MS_CLIENT_ID")+get("MS_REFRESH_TOKEN")+get("GOOGLE_CLIENT_ID")+get("GOOGLE_CLIENT_SECRET")+get("GOOGLE_REFRESH_TOKEN") == "" {
		fail("MS_CLIENT_ID, GOOGLE_CLIENT_ID", "no provider configured: set the MS_* pair, the GOOGLE_* set, or both")
	}

	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if log != nil {
		logStartup(log, getenv, c)
	}
	return c, nil
}

// Subjects splits ALLOWED_SUBJECTS on commas, trimming each entry and
// dropping empty ones.
func Subjects(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Disabled names the providers left off for want of credentials.
func (c *Config) Disabled() []string {
	var out []string
	if c.Microsoft == nil {
		out = append(out, "outlook")
	}
	if c.Google == nil {
		out = append(out, "gmail", "google-calendar")
	}
	return out
}

// Providers names the configured mail and calendar providers.
func (c *Config) Providers() []string {
	var out []string
	if c.Microsoft != nil {
		out = append(out, "outlook")
	}
	if c.Google != nil {
		out = append(out, "gmail", "google-calendar")
	}
	return out
}

func logStartup(log *slog.Logger, getenv func(string) string, c *Config) {
	var set []string
	for _, name := range known {
		if strings.TrimSpace(getenv(name)) != "" {
			set = append(set, name)
		}
	}
	sort.Strings(set)
	// Names only: values, secret or not, stay out of the log.
	log.Info("configuration loaded",
		"variables", strings.Join(set, ","),
		"providers", strings.Join(c.Providers(), ","),
		"providers_disabled", strings.Join(c.Disabled(), ","),
		"allowed_subjects", len(c.AllowedSubjects),
		"listen_addr", c.ListenAddr,
		"metrics_addr", c.MetricsAddr,
		"tz", c.Location.String())
}

// group returns a provider's variables when all are set; a partial set is
// an error naming the missing ones.
func group(get func(string) string, fail func(string, string, ...any), names ...string) ([]string, bool) {
	vals := make([]string, len(names))
	var missing []string
	for i, n := range names {
		vals[i] = get(n)
		if vals[i] == "" {
			missing = append(missing, n)
		}
	}
	switch len(missing) {
	case 0:
		return vals, true
	case len(names):
		return nil, false
	default:
		for _, n := range missing {
			fail(n, "required when %s is set", strings.Join(names, ", "))
		}
		return nil, false
	}
}

func withDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func absoluteURL(v string) (*url.URL, error) {
	u, err := url.Parse(v)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, errors.New("not an absolute URL")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("not an http or https URL")
	}
	return u, nil
}

// identifierURL checks a URL used as an identifier: the issuer, compared
// exactly against tokens, and the base URL, written into the
// WWW-Authenticate challenge and the resource metadata. Both must be https
// with nothing beyond scheme, host and path, and no character that would
// break the quoted challenge.
func identifierURL(v string) error {
	u, err := absoluteURL(v)
	if err != nil {
		return err
	}
	switch {
	case u.Scheme != "https":
		return errors.New("must use https")
	case u.User != nil:
		return errors.New("must not hold credentials")
	case u.RawQuery != "" || u.ForceQuery:
		return errors.New("must not have a query")
	case u.Fragment != "" || strings.Contains(v, "#"):
		return errors.New("must not have a fragment")
	case strings.ContainsFunc(v, func(r rune) bool { return r == '"' || r == '\\' || r == ' ' || unicode.IsControl(r) }):
		return errors.New("must not hold quotes, backslashes, spaces or control characters")
	}
	return nil
}

// jwksURL accepts https, or http only to a cluster-local Service, where the
// identity provider's internal endpoint may not terminate TLS.
func jwksURL(v string) error {
	u, err := absoluteURL(v)
	if err != nil {
		return err
	}
	if u.Scheme == "https" {
		return nil
	}
	h := strings.ToLower(u.Hostname())
	if strings.HasSuffix(h, ".svc") || strings.HasSuffix(h, ".svc.cluster.local") {
		return nil
	}
	return errors.New("must use https, or http to a host ending in .svc or .svc.cluster.local")
}

func port(addr string) (int, error) {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, errors.New("not host:port")
	}
	// Atoi and the listener both take a sign; the deploy check does not.
	n, err := strconv.Atoi(p)
	if err != nil || strings.TrimLeft(p, "0123456789") != "" || n < 1 || n > 65535 {
		return 0, errors.New("port must be 1–65535")
	}
	return n, nil
}
