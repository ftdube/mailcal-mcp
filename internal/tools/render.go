package tools

import (
	"strings"

	"github.com/ftdube/mailcal-mcp/internal/redact"
	"github.com/ftdube/mailcal-mcp/internal/sanitize"
)

// The delimiter pair enclosing each item's untrusted fields (FR-COM-8).
const (
	Open  = "⟦untrusted⟧"
	Close = "⟦/untrusted⟧"
)

// InjectionMark goes on a flagged item's header line, outside the delimiters.
const InjectionMark = "⚠ possible prompt injection"

// neutralize removes the delimiter's brackets from untrusted text, so neither
// marker can occur inside a pair.
var neutralize = strings.NewReplacer("⟦", "[", "⟧", "]")

type field struct{ label, text string }

// item collects one result item: the trusted header, then its untrusted
// fields, each flagged, sanitized and redacted as it is added.
type item struct {
	s       *Server
	c       *Call
	header  string
	fields  []field
	flagged bool
}

func (s *Server) item(c *Call, header string) *item {
	return &item{s: s, c: c, header: header}
}

// short adds a one-line field: subject, display name, snippet, title or
// location.
func (it *item) short(label, raw string) {
	it.add(label, sanitize.Field(raw), 0)
}

// long adds a body or description, cut to limit runes after redaction.
func (it *item) long(label, raw string, isHTML bool, limit int) {
	it.add(label, sanitize.Body([]byte(raw), "utf-8", isHTML), limit)
}

func (it *item) add(label string, content sanitize.Content, limit int) {
	// The flag reads hidden elements and original URLs (FR-INJ-4).
	if redact.Flag(content.FlagText) {
		it.flagged = true
	}
	text, counts := redact.Redact(content.Text, it.s.redaction())
	it.c.add(counts)
	if limit > 0 {
		text = sanitize.Truncate(text, limit)
	}
	it.fields = append(it.fields, field{label, neutralize.Replace(text)})
}

func (it *item) String() string {
	var b strings.Builder
	b.WriteString(it.header)
	if it.flagged {
		it.c.InjectionFlags++
		b.WriteString(" · " + InjectionMark)
	}
	b.WriteString("\n" + Open + "\n")
	for _, f := range it.fields {
		b.WriteString(f.label + ": " + f.text + "\n")
	}
	b.WriteString(Close + "\n")
	return b.String()
}

func (s *Server) redaction() redact.Options {
	r := s.Policy.Redaction
	return redact.Options{
		Phone:           r.Phone,
		LongNumbers:     r.LongNumbers,
		StreetAddresses: r.StreetAddresses,
		DropEmailDomain: r.EmailAddresses == "drop",
	}
}
