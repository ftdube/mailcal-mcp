package metrics

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/policy"
	"github.com/ftdube/mailcal-mcp/internal/provider"
	"github.com/ftdube/mailcal-mcp/internal/provider/gcal"
	"github.com/ftdube/mailcal-mcp/internal/provider/gmail"
	"github.com/ftdube/mailcal-mcp/internal/provider/outlook"
	"github.com/ftdube/mailcal-mcp/internal/redact"
	"github.com/ftdube/mailcal-mcp/internal/tools"
)

var update = flag.Bool("update", false, "rewrite testdata/metrics.golden")

// The second category needs escaping in a label value.
const testPolicy = `
withhold:
  - category: financial
    sender_domains: [bank.example]
  - category: "odd \"quoted\" \\ category\nline"
    subject_patterns: ['x']
`

func newMetrics(t *testing.T) (*Metrics, *bytes.Buffer) {
	t.Helper()
	pol, err := policy.Parse([]byte(testPolicy), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	m := New(pol, &audit)
	m.now = func() time.Time { return time.Date(2026, 12, 21, 15, 0, 0, 0, time.UTC) }
	return m, &audit
}

func get(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, path, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	w := get(t, m.Handler(), http.MethodGet, Path)
	if w.Code != http.StatusOK {
		t.Fatalf("scrape: %d", w.Code)
	}
	return w.Body.String()
}

// value returns the value of one series line, failing when it is absent.
func value(t *testing.T, body, series string) string {
	t.Helper()
	for line := range strings.Lines(body) {
		if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), series+" "); ok {
			return v
		}
	}
	t.Fatalf("no series %s", series)
	return ""
}

// BRD: FR-OBS-2
func TestExposition(t *testing.T) {
	m, _ := newMetrics(t)
	m.Record(tools.Call{Tool: "list_mail", Result: "ok", Duration: 300 * time.Millisecond,
		Redactions: redact.Counts{"CARD": 2}, WithheldBy: map[string]int{"odd \"quoted\" \\ category\nline": 1}, InjectionFlags: 1})
	m.Record(tools.Call{Tool: "list_mail", Result: "ok", Duration: 1 * time.Second})
	m.Record(tools.Call{Tool: "agenda", Result: "error", Duration: 45 * time.Second})
	m.ProviderError(outlook.Name)
	m.TokenRefresh(gmail.TokenName, "invalid_grant")
	m.AuthFailure(http.StatusForbidden)

	w := get(t, m.Handler(), http.MethodGet, Path)
	if got := w.Header().Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("Content-Type %q", got)
	}
	got := w.Body.Bytes()
	golden := "testdata/metrics.golden"
	if *update {
		if err := os.WriteFile(golden, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("exposition differs from %s (run with -update to see):\n%s", golden, got)
	}
	if scrape(t, m) != string(got) {
		t.Error("a second scrape differs: series order is not fixed")
	}

	body := string(got)
	for _, want := range []string{
		"# HELP mail_tool_seconds ", "# TYPE mail_tool_seconds histogram\n",
		`mail_withheld_total{category="odd \"quoted\" \\ category\nline"} 1` + "\n",
		`mail_tool_seconds_bucket{tool="agenda",le="30"} 0` + "\n" + `mail_tool_seconds_bucket{tool="agenda",le="+Inf"} 1` + "\n" +
			`mail_tool_seconds_sum{tool="agenda"} 45` + "\n" + `mail_tool_seconds_count{tool="agenda"} 1` + "\n",
		`mail_tool_seconds_bucket{tool="list_mail",le="0.25"} 0` + "\n" + `mail_tool_seconds_bucket{tool="list_mail",le="0.5"} 1` + "\n",
		`mail_tool_seconds_bucket{tool="list_mail",le="1"} 2` + "\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("exposition lacks %q", want)
		}
	}
}

func TestOnlyMetricsPath(t *testing.T) {
	m, _ := newMetrics(t)
	h := m.Handler()
	for _, p := range []string{"/", "/health", "/mcp", "/metrics/", "/metricsx", "/.well-known/oauth-protected-resource"} {
		if w := get(t, h, http.MethodGet, p); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := get(t, h, http.MethodPost, Path); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
	if w := get(t, h, http.MethodHead, Path); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d, %d bytes", w.Code, w.Body.Len())
	}
}

func TestHealth(t *testing.T) {
	w := get(t, Health(), http.MethodGet, "/health")
	if w.Code != http.StatusOK || w.Body.String() != `{"status":"ok"}` {
		t.Errorf("%d %q", w.Code, w.Body.String())
	}
}

// BRD: NFR-OBS-1
func TestCallsByResult(t *testing.T) {
	m, _ := newMetrics(t)
	// busy is the result tools reports when the limiter turns a call away
	// (NFR-PROV-1).
	for _, r := range []string{"ok", "ok", "error", "busy"} {
		m.Record(tools.Call{Tool: "read_mail", Result: r})
	}
	body := scrape(t, m)
	for r, want := range map[string]string{"ok": "2", "error": "1", "busy": "1"} {
		if got := value(t, body, `mail_tool_calls_total{tool="read_mail",result="`+r+`"}`); got != want {
			t.Errorf("%s: %s, want %s", r, got, want)
		}
	}
}

// BRD: NFR-OBS-2
func TestDurationPerCall(t *testing.T) {
	m, _ := newMetrics(t)
	for _, d := range []time.Duration{20 * time.Millisecond, 2 * time.Second, 12 * time.Second} {
		m.Record(tools.Call{Tool: "agenda", Result: "ok", Duration: d})
	}
	body := scrape(t, m)
	for series, want := range map[string]string{
		`mail_tool_seconds_bucket{tool="agenda",le="0.05"}`: "1",
		`mail_tool_seconds_bucket{tool="agenda",le="2.5"}`:  "2",
		`mail_tool_seconds_bucket{tool="agenda",le="10"}`:   "2",
		`mail_tool_seconds_bucket{tool="agenda",le="30"}`:   "3",
		`mail_tool_seconds_bucket{tool="agenda",le="+Inf"}`: "3",
		`mail_tool_seconds_sum{tool="agenda"}`:              "14.02",
		`mail_tool_seconds_count{tool="agenda"}`:            "3",
		`mail_tool_seconds_count{tool="list_mail"}`:         "0",
	} {
		if got := value(t, body, series); got != want {
			t.Errorf("%s: %s, want %s", series, got, want)
		}
	}
}

// BRD: NFR-OBS-3
func TestRedactionsMatchRedactCounts(t *testing.T) {
	m, _ := newMetrics(t)
	_, counts := redact.Redact("Card 4532015112830366, mail a.person@shop.example, call 514-555-0199, code 482913 is your verification code, card 4532015112830366.", redact.Defaults())
	if len(counts) < 3 {
		t.Fatalf("fixture yields too few kinds: %v", counts)
	}
	m.Record(tools.Call{Tool: "read_mail", Result: "ok", Redactions: counts})
	body := scrape(t, m)
	for _, kind := range redact.Kinds() {
		if got, want := value(t, body, `mail_redactions_total{kind="`+kind+`"}`), strconv.Itoa(counts[kind]); got != want {
			t.Errorf("%s: %s, want %s", kind, got, want)
		}
	}
}

// BRD: NFR-OBS-4
func TestWithheldPerItem(t *testing.T) {
	m, _ := newMetrics(t)
	m.Record(tools.Call{Tool: "list_mail", Result: "ok", Withheld: 4, WithheldBy: map[string]int{"financial": 3, policy.Unverified: 1}})
	m.Record(tools.Call{Tool: "list_mail", Result: "ok", Withheld: 1, WithheldBy: map[string]int{"financial": 1}})
	body := scrape(t, m)
	if got := value(t, body, `mail_withheld_total{category="financial"}`); got != "4" {
		t.Errorf("financial: %s", got)
	}
	if got := value(t, body, `mail_withheld_total{category="unverified"}`); got != "1" {
		t.Errorf("unverified: %s", got)
	}
}

// BRD: NFR-OBS-5
func TestInjectionFlags(t *testing.T) {
	m, _ := newMetrics(t)
	m.Record(tools.Call{Tool: "list_mail", Result: "ok", InjectionFlags: 2})
	m.Record(tools.Call{Tool: "read_mail", Result: "ok", InjectionFlags: 1})
	if got := value(t, scrape(t, m), "mail_injection_flags_total"); got != "3" {
		t.Errorf("flags: %s", got)
	}
}

type fakeTokens struct{}

func (fakeTokens) Token(context.Context) (string, error)           { return "t", nil }
func (fakeTokens) Refresh(context.Context, string) (string, error) { return "t", nil }

// BRD: NFR-OBS-6
func TestProviderErrorOnFake500(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	m, _ := newMetrics(t)
	a := &provider.API{Name: gmail.Name, Client: srv.Client(), Tokens: fakeTokens{}, Recorder: m}
	var out any
	if err := a.GetJSON(context.Background(), srv.URL, nil, &out); err == nil {
		t.Fatal("500 did not fail")
	}
	body := scrape(t, m)
	if got := value(t, body, `mail_provider_errors_total{provider="gmail"}`); got != "1" {
		t.Errorf("gmail: %s", got)
	}
	if got := value(t, body, `mail_provider_errors_total{provider="`+gcal.Name+`"}`); got != "0" {
		t.Errorf("%s: %s", gcal.Name, got)
	}
}

// BRD: NFR-OBS-7
func TestTokenRefreshByResult(t *testing.T) {
	m, _ := newMetrics(t)
	m.TokenRefresh(outlook.Name, "ok")
	m.TokenRefresh(outlook.Name, "ok")
	m.TokenRefresh(outlook.Name, "error")
	m.TokenRefresh(gmail.TokenName, "invalid_grant")
	body := scrape(t, m)
	for series, want := range map[string]string{
		`mail_token_refresh_total{provider="outlook",result="ok"}`:            "2",
		`mail_token_refresh_total{provider="outlook",result="error"}`:         "1",
		`mail_token_refresh_total{provider="outlook",result="invalid_grant"}`: "0",
		`mail_token_refresh_total{provider="google",result="invalid_grant"}`:  "1",
	} {
		if got := value(t, body, series); got != want {
			t.Errorf("%s: %s, want %s", series, got, want)
		}
	}
}

var labelPair = regexp.MustCompile(`(\w+)="((?:[^"\\]|\\.)*)"`)

// BRD: NFR-OBS-8
func TestLabelValuesFromFixedSets(t *testing.T) {
	m, _ := newMetrics(t)
	// Every path, including values outside the sets, which are dropped.
	for _, r := range []string{"ok", "error", "busy", "CANARY-RESULT"} {
		for _, tool := range append(tools.Names(), "CANARY-TOOL") {
			m.Record(tools.Call{Tool: tool, Result: r, Duration: time.Second, InjectionFlags: 1,
				Redactions: redact.Counts{"CARD": 1, "CANARY-KIND": 1},
				WithheldBy: map[string]int{"financial": 1, policy.Unverified: 1, "CANARY-CATEGORY": 1}})
		}
	}
	for _, p := range []string{outlook.Name, gmail.Name, gcal.Name, "CANARY-PROVIDER"} {
		m.ProviderError(p)
		for _, r := range []string{"ok", "error", "invalid_grant", "CANARY-REFRESH"} {
			m.TokenRefresh(p, r)
		}
	}
	for _, s := range []int{401, 403, 500} {
		m.AuthFailure(s)
	}

	fixed := map[string][]string{
		"tool":     tools.Names(),
		"result":   {"ok", "error", "busy", "invalid_grant"},
		"kind":     redact.Kinds(),
		"category": {"financial", `odd \"quoted\" \\ category\nline`, policy.Unverified},
		"provider": {outlook.Name, gmail.Name, gmail.TokenName, gcal.Name},
		"status":   {"401", "403"},
		"le":       {"0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10", "30", "+Inf"},
	}
	seen := map[string]map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(scrape(t, m)))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "CANARY") {
			t.Errorf("value outside the sets exposed: %s", line)
		}
		for _, p := range labelPair.FindAllStringSubmatch(line, -1) {
			set, ok := fixed[p[1]]
			if !ok {
				t.Errorf("unexpected label %s in %s", p[1], line)
				continue
			}
			if !slices.Contains(set, p[2]) {
				t.Errorf("label %s=%q outside its set", p[1], p[2])
			}
			if seen[p[1]] == nil {
				seen[p[1]] = map[string]bool{}
			}
			seen[p[1]][p[2]] = true
		}
	}
	for label := range fixed {
		if len(seen[label]) == 0 {
			t.Errorf("label %s never exposed", label)
		}
	}
}

func TestAuditLineHoldsCountsOnly(t *testing.T) {
	m, audit := newMetrics(t)
	m.Record(tools.Call{Tool: "agenda", Account: tools.CalendarAccount, Result: "ok"})
	if got, want := audit.String(), `{"time":"2026-12-21T15:00:00Z","event":"tool_call","tool":"agenda","account":"google-calendar","returned":0,"withheld":0,"withheld_by":{},"redactions":{},"injection_flags":0,"query_length":0,"result":"ok","duration_seconds":0}`+"\n"; got != want {
		t.Errorf("audit line\n got %s\nwant %s", got, want)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestAuditWriteFailureDoesNotStopCounting(t *testing.T) {
	pol, _ := policy.Parse([]byte(testPolicy), slog.New(slog.DiscardHandler))
	m := New(pol, failingWriter{})
	m.Record(tools.Call{Tool: "agenda", Result: "ok"})
	if got := value(t, scrape(t, m), `mail_tool_calls_total{tool="agenda",result="ok"}`); got != "1" {
		t.Errorf("calls: %s", got)
	}
}
