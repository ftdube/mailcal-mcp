package config

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func validEnv(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policy, []byte("withhold:\n  - category: x\n    sender_domains: [bank.example]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"OIDC_ISSUER":      "https://idp.example/mail/",
		"OIDC_JWKS_URI":    "https://idp.example/mail/jwks/",
		"MCP_CLIENT_ID":    "mail-client",
		"MCP_BASE_URL":     "https://mail.example",
		"ALLOWED_SUBJECTS": "owner",
		"POLICY_PATH":      policy,
		"STATE_PATH":       dir,
		"MS_CLIENT_ID":     "mid",
		"MS_REFRESH_TOKEN": "mr",
	}
}

func load(env map[string]string) (*Config, error) {
	return Load(func(k string) string { return env[k] }, nil)
}

func mustFail(t *testing.T, env map[string]string, name string) {
	t.Helper()
	_, err := load(env)
	if err == nil {
		t.Fatalf("accepted; want an error naming %s", name)
	}
	if !strings.Contains(err.Error(), name+":") {
		t.Errorf("error does not name %s: %v", name, err)
	}
}

func TestValidEnvironment(t *testing.T) {
	c, err := load(validEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8000" || c.MetricsAddr != ":9090" || c.Location.String() != "UTC" || c.Policy == nil {
		t.Errorf("defaults: %+v", c)
	}
	if c.Microsoft == nil || c.Google != nil || !slices.Equal(c.Providers(), []string{"outlook"}) {
		t.Errorf("providers: %v", c.Providers())
	}
}

// BRD: FR-TOK-7
func TestProvidersWithoutCredentialsAreDisabled(t *testing.T) {
	env := validEnv(t)
	delete(env, "MS_CLIENT_ID")
	delete(env, "MS_REFRESH_TOKEN")
	if _, err := load(env); err == nil || !strings.Contains(err.Error(), "no provider configured") {
		t.Errorf("started with no provider: %v", err)
	}

	env = validEnv(t)
	var buf bytes.Buffer
	c, err := Load(func(k string) string { return env[k] }, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(c.Disabled(), []string{"gmail", "google-calendar"}) || !strings.Contains(buf.String(), "providers_disabled=gmail,google-calendar") {
		t.Errorf("disabled %v, log %s", c.Disabled(), buf.String())
	}
}

// BRD: FR-CFG-1
func TestRequiredAndInvalidVariables(t *testing.T) {
	for _, name := range []string{"OIDC_ISSUER", "OIDC_JWKS_URI", "MCP_CLIENT_ID", "MCP_BASE_URL", "ALLOWED_SUBJECTS", "POLICY_PATH"} {
		t.Run("missing "+name, func(t *testing.T) {
			env := validEnv(t)
			delete(env, name)
			mustFail(t, env, name)
		})
	}
	invalid := []struct{ name, value string }{
		{"TZ", "America/Montreall"},
		{"TZ", "Local"},
		{"METRICS_ADDR", ":8000"},
		{"LISTEN_ADDR", "8000"},
		{"LISTEN_ADDR", ":0"},
		{"LISTEN_ADDR", ":+8000"},
		{"METRICS_ADDR", "host:http"},
		{"STATE_PATH", "/nonexistent/state"},
		{"POLICY_PATH", "/nonexistent/policy.yaml"},
	}
	for _, c := range invalid {
		t.Run(c.name+"="+c.value, func(t *testing.T) {
			env := validEnv(t)
			env[c.name] = c.value
			mustFail(t, env, c.name)
		})
	}
	env := validEnv(t)
	env["TZ"] = "America/Montreal"
	env["LISTEN_ADDR"] = "0.0.0.0:8080"
	env["METRICS_ADDR"] = ":8000"
	c, err := load(env)
	if err != nil || c.Location.String() != "America/Montreal" {
		t.Errorf("valid TZ and ports rejected: %v", err)
	}
}

func TestInvalidPolicyAndStatePath(t *testing.T) {
	env := validEnv(t)
	if err := os.WriteFile(env["POLICY_PATH"], []byte("withold: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustFail(t, env, "POLICY_PATH")

	env = validEnv(t)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	env["STATE_PATH"] = file
	mustFail(t, env, "STATE_PATH")

	if os.Geteuid() != 0 {
		env = validEnv(t)
		ro := filepath.Join(t.TempDir(), "ro")
		if err := os.Mkdir(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		env["STATE_PATH"] = ro
		mustFail(t, env, "STATE_PATH")
	}
}

// BRD: FR-CFG-2
func TestProviderSets(t *testing.T) {
	env := validEnv(t)
	env["GOOGLE_CLIENT_ID"] = "gid"
	mustFail(t, env, "GOOGLE_CLIENT_SECRET")
	mustFail(t, env, "GOOGLE_REFRESH_TOKEN")

	env = validEnv(t)
	delete(env, "MS_CLIENT_ID")
	mustFail(t, env, "MS_CLIENT_ID")

	env = validEnv(t)
	env["MS_CLIENT_ID"], env["MS_REFRESH_TOKEN"] = "mid", "mr"
	env["GOOGLE_CLIENT_ID"], env["GOOGLE_CLIENT_SECRET"], env["GOOGLE_REFRESH_TOKEN"] = "gid", "gs", "gr"
	c, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	if *c.Microsoft != (Microsoft{"mid", "mr"}) || *c.Google != (Google{"gid", "gs", "gr"}) {
		t.Errorf("got %+v %+v", c.Microsoft, c.Google)
	}
	if !slices.Equal(c.Providers(), []string{"outlook", "gmail", "google-calendar"}) {
		t.Errorf("providers %v", c.Providers())
	}
}

// BRD: FR-CFG-3
func TestURLs(t *testing.T) {
	cases := []struct {
		name, value string
		ok          bool
	}{
		{"MCP_BASE_URL", "https://mail.example", true},
		{"MCP_BASE_URL", "https://mail.example/", false},
		{"MCP_BASE_URL", "http://mail.example", false},
		{"MCP_BASE_URL", "mail.example", false},
		{"MCP_BASE_URL", "/mcp", false},
		{"OIDC_ISSUER", "https://idp.example/app/", true},
		{"OIDC_ISSUER", "idp.example", false},
		{"OIDC_ISSUER", "ftp://idp.example", false},
		{"OIDC_ISSUER", "http://idp.example/mail/", false},
		{"OIDC_ISSUER", "https://idp.example/mail/?x=1", false},
		{"OIDC_ISSUER", "https://idp.example/mail/#f", false},
		{"MCP_BASE_URL", "https://mail.example/mcp", true},
		{"MCP_BASE_URL", "https://mail.example:8443", true},
		{"MCP_BASE_URL", "https://user@mail.example", false},
		{"MCP_BASE_URL", "https://mail.example?x", false},
		{"MCP_BASE_URL", "https://mail.example/?", false},
		{"MCP_BASE_URL", "https://mail.example#frag", false},
		{"MCP_BASE_URL", "https://mail.example#", false},
		{"MCP_BASE_URL", `https://mail.example/a"b`, false},
		{"MCP_BASE_URL", " https://mail.example", false},
		{"MCP_BASE_URL", "https://mail.example ", false},
		{"MCP_BASE_URL", "https://mail.example\t", false},
		{"MCP_BASE_URL", "https://mail.example/\u0085", false},
		{"MCP_BASE_URL", "https://mail.example/\u009f", false},
		{"OIDC_ISSUER", " https://idp.example/mail/", false},
		{"OIDC_ISSUER", "https://idp.example/mail/\n", false},
		{"MCP_BASE_URL", "https://mail.example/café", true},
		{"MCP_BASE_URL", `https://mail.example/a\b`, false},
		{"OIDC_JWKS_URI", "https://idp.example/jwks", true},
		{"OIDC_JWKS_URI", "http://idp.example/jwks", false},
		{"OIDC_JWKS_URI", "http://idp.auth.svc:9000/jwks", true},
		{"OIDC_JWKS_URI", "http://idp.auth.svc.cluster.local/jwks", true},
		{"OIDC_JWKS_URI", "http://idp.svc.example/jwks", false},
		{"OIDC_JWKS_URI", "jwks", false},
	}
	for _, c := range cases {
		env := validEnv(t)
		env[c.name] = c.value
		_, err := load(env)
		if c.ok && err != nil {
			t.Errorf("%s=%q rejected: %v", c.name, c.value, err)
		}
		if !c.ok {
			if err == nil || !strings.Contains(err.Error(), c.name+":") {
				t.Errorf("%s=%q: got %v", c.name, c.value, err)
			}
		}
	}
}

// BRD: FR-CFG-4
func TestSubjects(t *testing.T) {
	if got := Subjects(" a, ,b "); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("got %q", got)
	}
}

// BRD: FR-AUTH-8
func TestEmptyAllowedSubjectsStopsStartup(t *testing.T) {
	for _, v := range []string{"", " , "} {
		env := validEnv(t)
		env["ALLOWED_SUBJECTS"] = v
		mustFail(t, env, "ALLOWED_SUBJECTS")
	}
	env := validEnv(t)
	delete(env, "ALLOWED_SUBJECTS")
	mustFail(t, env, "ALLOWED_SUBJECTS")
}

// BRD: NFR-CFG-1
func TestStartupLogNamesNoSecret(t *testing.T) {
	env := validEnv(t)
	env["MS_CLIENT_ID"], env["MS_REFRESH_TOKEN"] = "mid", "CANARY-MS-REFRESH"
	env["GOOGLE_CLIENT_ID"], env["GOOGLE_CLIENT_SECRET"], env["GOOGLE_REFRESH_TOKEN"] = "gid", "CANARY-G-SECRET", "CANARY-G-REFRESH"
	var buf bytes.Buffer
	if _, err := Load(func(k string) string { return env[k] }, slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, canary := range []string{"CANARY-MS-REFRESH", "CANARY-G-SECRET", "CANARY-G-REFRESH"} {
		if strings.Contains(out, canary) {
			t.Errorf("log holds %s: %s", canary, out)
		}
	}
	for _, want := range []string{"MS_REFRESH_TOKEN", "GOOGLE_CLIENT_SECRET", "OIDC_ISSUER", "providers=outlook,gmail,google-calendar"} {
		if !strings.Contains(out, want) {
			t.Errorf("log lacks %s: %s", want, out)
		}
	}
}
