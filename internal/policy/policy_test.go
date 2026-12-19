package policy

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustParse(t *testing.T, doc string) *Policy {
	t.Helper()
	p, err := Parse([]byte(doc), nil)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

const base = `
withhold:
  - category: banking
    sender_domains: [bank.example]
    subject_patterns: ['verification code']
  - category: health
    subject_patterns: ['lab results', 'verification']
`

// BRD: FR-POL-1
func TestLoadReadsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("withhold: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := p.MatchMail("a@bank.example", "hi"); !ok {
		t.Error("a change to the file after loading changed the policy")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), nil); err == nil {
		t.Error("missing file loaded")
	}
}

// BRD: FR-POL-2
func TestUnknownKeyStopsStartup(t *testing.T) {
	for _, doc := range []string{
		"withold: []\n",
		"withhold:\n  - category: x\n    sender_domain: [a.example]\n",
		"limits:\n  body_char: 10\n",
	} {
		_, err := Parse([]byte(doc), nil)
		if err == nil {
			t.Errorf("%q accepted", doc)
			continue
		}
		key := strings.Fields(strings.Split(strings.TrimSpace(doc), "\n")[len(strings.Split(strings.TrimSpace(doc), "\n"))-1])[0]
		key = strings.TrimSuffix(strings.TrimPrefix(key, "- "), ":")
		if !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "line") {
			t.Errorf("error does not name %q and its line: %v", key, err)
		}
	}
}

// BRD: FR-POL-3
func TestBadPatternStopsStartup(t *testing.T) {
	doc := "withhold:\n  - category: x\n    subject_patterns: ['a', 'b', '(?<=x)']\n"
	_, err := Parse([]byte(doc), nil)
	if err == nil || !strings.Contains(err.Error(), "withhold[0].subject_patterns[2]") {
		t.Errorf("got %v", err)
	}
	_, err = Parse([]byte("calendar:\n  withhold_title_patterns: ['(']\n"), nil)
	if err == nil || !strings.Contains(err.Error(), "calendar.withhold_title_patterns[0]") {
		t.Errorf("got %v", err)
	}
}

// BRD: FR-POL-4
func TestRuleMatchesDomainOrSubject(t *testing.T) {
	p := mustParse(t, base)
	cases := []struct {
		from, subject string
		want          bool
	}{
		{"x@bank.example", "hello", true},
		{"x@Mail.Bank.example", "hello", true},
		{"x@evilbank.example", "hello", false},
		{"x@bank.example.evil.example", "hello", false},
		{"x@shop.example", "Your verification code", true},
		{"x@shop.example", "hello", false},
	}
	for _, c := range cases {
		if _, got := p.MatchMail(c.from, c.subject); got != c.want {
			t.Errorf("MatchMail(%q, %q) = %v, want %v", c.from, c.subject, got, c.want)
		}
	}
}

// BRD: FR-POL-5
func TestMatchUsesFromAddress(t *testing.T) {
	p := mustParse(t, base)
	if _, ok := p.MatchMail(`"bank.example" <x@evil.example>`, "hi"); ok {
		t.Error("display name matched a domain rule")
	}
	if _, ok := p.MatchMail(`"Evil" <x@bank.example>`, "hi"); !ok {
		t.Error("address behind a display name not matched")
	}
	for _, from := range []string{"", "not an address", "a@b.example, c@d.example"} {
		if cat, ok := p.MatchMail(from, "hi"); !ok || cat != Unverified {
			t.Errorf("From %q: got %q %v, want unverified", from, cat, ok)
		}
	}
}

// BRD: FR-POL-6
func TestPatternsMatchNormalisedTextIgnoringCase(t *testing.T) {
	p := mustParse(t, base)
	if cat, ok := p.MatchMail("x@shop.example", "Verifi\u200Bcation Code"); !ok || cat != "banking" {
		t.Errorf("got %q %v", cat, ok)
	}
	if cat, ok := p.MatchMail("x@shop.example", "ＶＥＲＩＦＩＣＡＴＩＯＮ ＣＯＤＥ"); !ok || cat != "banking" {
		t.Errorf("full-width: got %q %v", cat, ok)
	}
}

// BRD: FR-POL-7
func TestFirstMatchingRuleWins(t *testing.T) {
	p := mustParse(t, base)
	// "verification code" matches both rules; the first in file order wins.
	if cat, _ := p.MatchMail("x@shop.example", "verification code"); cat != "banking" {
		t.Errorf("got %q", cat)
	}
	if cat, _ := p.MatchMail("x@shop.example", "verification"); cat != "health" {
		t.Errorf("got %q", cat)
	}
}

// BRD: FR-POL-8
func TestLimits(t *testing.T) {
	p := mustParse(t, "withhold: []\n")
	if p.Limits != (Limits{BodyChars: 6000, ListMax: 50, DaysMax: 90}) {
		t.Errorf("defaults: %+v", p.Limits)
	}
	for _, doc := range []string{"limits: {body_chars: 0}", "limits: {body_chars: 50001}", "limits: {list_max: 201}", "limits: {list_max: -1}", "limits: {days_max: 366}"} {
		if _, err := Parse([]byte(doc), nil); err == nil {
			t.Errorf("%q accepted", doc)
		}
	}
	p = mustParse(t, "limits: {body_chars: 50000, list_max: 200, days_max: 365}")
	if p.Limits != (Limits{BodyChars: 50000, ListMax: 200, DaysMax: 365}) {
		t.Errorf("bounds: %+v", p.Limits)
	}
}

// BRD: FR-POL-9
func TestRedactionToggles(t *testing.T) {
	p := mustParse(t, "withhold: []\n")
	if p.Redaction != (Redaction{Phone: true, LongNumbers: true, StreetAddresses: true, EmailAddresses: EmailKeepDomain}) {
		t.Errorf("defaults: %+v", p.Redaction)
	}
	p = mustParse(t, "redaction: {phone: false, long_numbers: false, street_addresses: false, email_addresses: drop}")
	if p.Redaction != (Redaction{EmailAddresses: EmailDrop}) {
		t.Errorf("set: %+v", p.Redaction)
	}
	if _, err := Parse([]byte("redaction: {email_addresses: hide}"), nil); err == nil {
		t.Error("unknown email_addresses value accepted")
	}
	if _, err := Parse([]byte("redaction: {phone: maybe}"), nil); err == nil {
		t.Error("non-boolean toggle accepted")
	}
}

func exampleDomainsOnly(p *Policy) bool {
	for _, r := range p.Withhold {
		for _, d := range r.SenderDomains {
			if d != "example" && !strings.HasSuffix(d, ".example") {
				return false
			}
		}
	}
	return true
}

func examplePolicy(t *testing.T, log *slog.Logger) *Policy {
	t.Helper()
	p, err := Load(filepath.Join("..", "..", "deploy", "policy.yaml"), log)
	if err != nil {
		t.Fatalf("example policy: %v", err)
	}
	return p
}

// BRD: FR-POL-10
func TestExamplePolicy(t *testing.T) {
	p := examplePolicy(t, nil)
	if !exampleDomainsOnly(p) {
		t.Error("example policy names a non-example domain")
	}
	if exampleDomainsOnly(mustParse(t, "withhold:\n  - category: x\n    sender_domains: [bank.com]\n")) {
		t.Error("the domain check accepts a real domain")
	}
	if cat, ok := p.MatchMail("x@any.example", "Votre code de vérification"); !ok || cat != "security" {
		t.Errorf("example policy: got %q %v", cat, ok)
	}
	if !p.MatchTitle("Dentist") || p.MatchTitle("Lunch") {
		t.Error("example title patterns")
	}
	if name, ok := p.CalendarName("primary"); !ok || name != "Personal" {
		t.Errorf("calendar name: %q %v", name, ok)
	}
	if _, ok := p.CalendarName("other"); ok {
		t.Error("unlisted calendar has a name")
	}
}

// BRD: FR-POL-11
func TestWarnsWithoutSenderDomains(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	examplePolicy(t, log)
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("no warning: %q", buf.String())
	}
	buf.Reset()
	if _, err := Parse([]byte(base), log); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Errorf("warned with a sender domain: %q", buf.String())
	}
}

func TestValidation(t *testing.T) {
	for _, doc := range []string{
		"withhold:\n  - sender_domains: [a.example]\n",
		"withhold:\n  - category: unverified\n    sender_domains: [a.example]\n",
		"withhold:\n  - category: x\n",
		"withhold:\n  - category: x\n    sender_domains: ['a b']\n",
		"withhold:\n  - category: x\n    sender_domains: ['*']\n",
		"withhold:\n  - category: x\n    sender_domains: ['*.bank.example']\n",
		"withhold:\n  - category: x\n    sender_domains: ['-bank.example']\n",
		"withhold:\n  - category: x\n    sender_domains: ['bank..example']\n",
		"calendar:\n  calendars:\n    - id: primary\n",
		"withhold: [\n",
		"withhold: []\n---\nwithold: []\n",
		"withhold: []\n---\nwithhold: []\n",
	} {
		if _, err := Parse([]byte(doc), nil); err == nil {
			t.Errorf("%q accepted", doc)
		}
	}
}

func TestDomainSyntaxAccepts(t *testing.T) {
	for _, d := range []string{"bank.example", "Bank.Example.", "xn--mnchen-3ya.example", "münchen.example", "example"} {
		if _, err := Parse([]byte("withhold:\n  - category: x\n    sender_domains: ['"+d+"']\n"), nil); err != nil {
			t.Errorf("%q rejected: %v", d, err)
		}
	}
}
