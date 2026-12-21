// Package metrics counts tool calls, provider errors, token refreshes and
// authentication failures, serves them in the Prometheus text exposition
// format, and writes one JSON audit line per tool call. Every label value
// comes from a set fixed at construction; an observation with any other value
// is dropped, so no caller can put content in a label.
package metrics

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/policy"
	"github.com/ftdube/mailcal-mcp/internal/provider/gcal"
	"github.com/ftdube/mailcal-mcp/internal/provider/gmail"
	"github.com/ftdube/mailcal-mcp/internal/provider/outlook"
	"github.com/ftdube/mailcal-mcp/internal/redact"
	"github.com/ftdube/mailcal-mcp/internal/tools"
)

// Path is the only path the metrics handler serves.
const Path = "/metrics"

// ContentType is the Prometheus text exposition format, version 0.0.4.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Buckets are the upper bounds, in seconds, of mail_tool_seconds. A call
// waits up to tools.MaxWait for a slot before it reaches a provider.
var Buckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

// Label sets beyond the tool names, placeholder kinds and policy categories.
var (
	callResults    = []string{"busy", "error", "ok"}
	refreshResults = []string{"error", "invalid_grant", "ok"}
	authStatuses   = []string{"401", "403"}
)

// Metrics implements provider.Recorder, tokenstore.Recorder, tools.Recorder
// and auth.Recorder.
type Metrics struct {
	audit io.Writer
	now   func() time.Time

	mu        sync.Mutex
	calls     *counter
	seconds   *histogram
	redacted  *counter
	withheld  *counter
	flags     *counter
	provErrs  *counter
	refreshes *counter
	authFails *counter
}

// New returns metrics whose category label takes the policy's categories and
// policy.Unverified, and which writes audit lines to audit (stdout in
// production).
func New(pol *policy.Policy, audit io.Writer) *Metrics {
	toolNames := sorted(tools.Names())
	categories := []string{policy.Unverified}
	for _, r := range pol.Withhold {
		categories = append(categories, r.Category)
	}
	return &Metrics{
		audit:     audit,
		now:       time.Now,
		calls:     newCounter("mail_tool_calls_total", "Tool calls by tool and result.", []string{"tool", "result"}, toolNames, callResults),
		seconds:   newHistogram("mail_tool_seconds", "Tool call duration in seconds.", "tool", toolNames, Buckets),
		redacted:  newCounter("mail_redactions_total", "Placeholders written by redaction, by kind.", []string{"kind"}, redact.Kinds()),
		withheld:  newCounter("mail_withheld_total", "Messages withheld by policy, by category.", []string{"category"}, sorted(categories)),
		flags:     newCounter("mail_injection_flags_total", "Items flagged as possible prompt injection.", nil),
		provErrs:  newCounter("mail_provider_errors_total", "Failed provider requests by provider.", []string{"provider"}, sorted([]string{gcal.Name, gmail.Name, outlook.Name})),
		refreshes: newCounter("mail_token_refresh_total", "Token refreshes by provider and result.", []string{"provider", "result"}, sorted([]string{gmail.TokenName, outlook.Name}), refreshResults),
		authFails: newCounter("mail_auth_failures_total", "Rejected requests by status.", []string{"status"}, authStatuses),
	}
}

// Record counts one tool call and writes its audit line.
func (m *Metrics) Record(c tools.Call) {
	m.mu.Lock()
	m.calls.add(1, c.Tool, c.Result)
	m.seconds.observe(c.Duration.Seconds(), c.Tool)
	for kind, n := range c.Redactions {
		m.redacted.add(n, kind)
	}
	for category, n := range c.WithheldBy {
		m.withheld.add(n, category)
	}
	m.flags.add(c.InjectionFlags)
	m.mu.Unlock()
	m.writeAudit(c)
}

// ProviderError counts one failed provider request.
func (m *Metrics) ProviderError(provider string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.provErrs.add(1, provider)
}

// TokenRefresh counts one token refresh.
func (m *Metrics) TokenRefresh(provider, result string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshes.add(1, provider, result)
}

// AuthFailure counts one request rejected with status 401 or 403.
func (m *Metrics) AuthFailure(status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.authFails.add(1, strconv.Itoa(status))
}

// auditLine is NFR-OBS-9's line: names from fixed sets and counts, never
// content.
type auditLine struct {
	Time            string         `json:"time"`
	Event           string         `json:"event"`
	Tool            string         `json:"tool"`
	Account         string         `json:"account"`
	Returned        int            `json:"returned"`
	Withheld        int            `json:"withheld"`
	WithheldBy      map[string]int `json:"withheld_by"`
	Redactions      map[string]int `json:"redactions"`
	InjectionFlags  int            `json:"injection_flags"`
	QueryLength     int            `json:"query_length"`
	Result          string         `json:"result"`
	DurationSeconds float64        `json:"duration_seconds"`
}

func (m *Metrics) writeAudit(c tools.Call) {
	line := auditLine{
		Time:            m.now().UTC().Format(time.RFC3339Nano),
		Event:           "tool_call",
		Tool:            c.Tool,
		Account:         c.Account,
		Returned:        c.Returned,
		Withheld:        c.Withheld,
		WithheldBy:      nonNil(c.WithheldBy),
		Redactions:      nonNil(c.Redactions),
		InjectionFlags:  c.InjectionFlags,
		QueryLength:     c.QueryLength,
		Result:          c.Result,
		DurationSeconds: c.Duration.Seconds(),
	}
	b, err := json.Marshal(line)
	if err != nil {
		return
	}
	b = append(b, '\n')
	m.mu.Lock()
	defer m.mu.Unlock()
	_, _ = m.audit.Write(b)
}

func nonNil(in map[string]int) map[string]int {
	if in == nil {
		return map[string]int{}
	}
	return in
}

// Handler serves the exposition at Path and 404 on any other path.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != Path {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var b strings.Builder
		m.expose(&b)
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		_, _ = io.WriteString(w, b.String())
	})
}

// expose writes every series, in a fixed order, to b.
func (m *Metrics) expose(b *strings.Builder) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls.write(b)
	m.seconds.write(b)
	m.redacted.write(b)
	m.withheld.write(b)
	m.flags.write(b)
	m.provErrs.write(b)
	m.refreshes.write(b)
	m.authFails.write(b)
}

// Health answers 200 with exactly {"status":"ok"} (FR-OBS-1).
func Health() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
}

// counter is a counter family whose series are every combination of its
// label sets, created at zero.
type counter struct {
	name, help string
	labels     []string
	keys       [][]string
	vals       map[string]int
}

func newCounter(name, help string, labels []string, sets ...[]string) *counter {
	c := &counter{name: name, help: help, labels: labels, keys: product(sets), vals: map[string]int{}}
	for _, k := range c.keys {
		c.vals[key(k)] = 0
	}
	return c
}

func (c *counter) add(n int, values ...string) {
	k := key(values)
	if _, ok := c.vals[k]; ok && n > 0 {
		c.vals[k] += n
	}
}

func (c *counter) write(b *strings.Builder) {
	header(b, c.name, c.help, "counter")
	for _, k := range c.keys {
		sample(b, c.name, c.labels, k, "", "", strconv.Itoa(c.vals[key(k)]))
	}
}

// histogram is a histogram family with one label.
type histogram struct {
	name, help string
	label      string
	values     []string
	bounds     []float64
	series     map[string]*hseries
}

type hseries struct {
	buckets []uint64 // per bound, not cumulative; the last is +Inf
	sum     float64
	count   uint64
}

func newHistogram(name, help, label string, values []string, bounds []float64) *histogram {
	h := &histogram{name: name, help: help, label: label, values: values, bounds: bounds, series: map[string]*hseries{}}
	for _, v := range values {
		h.series[v] = &hseries{buckets: make([]uint64, len(bounds)+1)}
	}
	return h
}

func (h *histogram) observe(v float64, value string) {
	s, ok := h.series[value]
	if !ok || math.IsNaN(v) {
		return
	}
	i, _ := slices.BinarySearch(h.bounds, v)
	s.buckets[i]++
	s.sum += v
	s.count++
}

func (h *histogram) write(b *strings.Builder) {
	header(b, h.name, h.help, "histogram")
	labels := []string{h.label}
	for _, v := range h.values {
		s := h.series[v]
		var cum uint64
		for i, n := range s.buckets {
			cum += n
			le := "+Inf"
			if i < len(h.bounds) {
				le = formatFloat(h.bounds[i])
			}
			sample(b, h.name+"_bucket", labels, []string{v}, "le", le, strconv.FormatUint(cum, 10))
		}
		sample(b, h.name+"_sum", labels, []string{v}, "", "", formatFloat(s.sum))
		sample(b, h.name+"_count", labels, []string{v}, "", "", strconv.FormatUint(s.count, 10))
	}
}

func header(b *strings.Builder, name, help, typ string) {
	b.WriteString("# HELP " + name + " " + help + "\n")
	b.WriteString("# TYPE " + name + " " + typ + "\n")
}

// sample writes one line; extra, when not empty, is a last label (le).
func sample(b *strings.Builder, name string, labels, values []string, extra, extraValue, v string) {
	b.WriteString(name)
	if len(labels) > 0 || extra != "" {
		b.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(l + `="` + escape(values[i]) + `"`)
		}
		if extra != "" {
			if len(labels) > 0 {
				b.WriteByte(',')
			}
			b.WriteString(extra + `="` + escape(extraValue) + `"`)
		}
		b.WriteByte('}')
	}
	b.WriteString(" " + v + "\n")
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

func escape(s string) string { return labelEscaper.Replace(s) }

func formatFloat(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

func key(values []string) string { return strings.Join(values, "\x00") }

// product returns every combination of one value from each set, in order.
func product(sets [][]string) [][]string {
	out := [][]string{{}}
	for _, set := range sets {
		var next [][]string
		for _, prefix := range out {
			for _, v := range set {
				next = append(next, append(slices.Clone(prefix), v))
			}
		}
		out = next
	}
	return out
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}
