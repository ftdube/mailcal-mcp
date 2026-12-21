// Package redact replaces personal identifiers in sanitized text with typed
// placeholders, deterministically and without a model. Detectors find
// candidates with RE2, then check boundaries and checksums in code, since RE2
// has no lookaround.
package redact

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ftdube/mailcal-mcp/internal/sanitize"
)

// Options are the policy's redaction toggles.
type Options struct {
	Phone           bool
	LongNumbers     bool
	StreetAddresses bool
	DropEmailDomain bool
}

// Defaults match the policy's defaults: every toggle on, email domains kept.
func Defaults() Options {
	return Options{Phone: true, LongNumbers: true, StreetAddresses: true}
}

// Counts holds the number of placeholders produced, by kind.
type Counts map[string]int

type match struct {
	start, end int
	repl       string
}

type detector struct {
	kind string
	on   func(Options) bool
	find func(s string, o Options) []match
}

// The order is FR-RED-1's: codes, email addresses, then checksummed and
// keyword-gated detectors before broad ones.
var detectors = []detector{
	{kind: "CODE", find: findCodes},
	{kind: "EMAIL", find: findEmails},
	{kind: "TOKEN", find: findTokens},
	{kind: "IBAN", find: findIBANs},
	{kind: "CARD", find: findCards},
	{kind: "SSN", find: findSSNs},
	{kind: "SIN", find: findSINs},
	{kind: "HEALTH-CARD", find: findHealthCardsQC},
	{kind: "HEALTH-CARD", find: findHealthCardsON},
	{kind: "LICENCE", find: findLicences},
	{kind: "PASSPORT", find: findPassports},
	{kind: "DOB", find: findDOBs},
	{kind: "ACCOUNT", find: findAccounts},
	{kind: "POSTAL", find: findPostalCodes},
	{kind: "ADDRESS", find: findAddresses, on: func(o Options) bool { return o.StreetAddresses }},
	{kind: "PHONE", find: findPhones, on: func(o Options) bool { return o.Phone }},
	{kind: "NUMBER", find: findLongNumbers, on: func(o Options) bool { return o.LongNumbers }},
}

// Kinds returns every placeholder kind Redact counts, sorted.
func Kinds() []string {
	var kinds []string
	for _, d := range detectors {
		if !slices.Contains(kinds, d.kind) {
			kinds = append(kinds, d.kind)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// maxPlaceholderDigits is the largest digit group (sanitize.DigitGroup) a
// protected placeholder may hold.
// No placeholder this package or sanitize generates holds more, so a
// lookalike carrying an identifier (`[EMAIL@4532-0151-1283-0366.example]`)
// is not protected and its digits are still redacted.
const maxPlaceholderDigits = 8

// Redact replaces every detected identifier in s and counts the
// placeholders by kind. Existing placeholders are left as they are, so
// Redact(Redact(s)) == Redact(s).
func Redact(s string, o Options) (string, Counts) {
	s = strings.ToValidUTF8(s, "�")
	counts := Counts{}
	for _, d := range detectors {
		if d.on != nil && !d.on(o) {
			continue
		}
		protected := protectedSpans(s)
		var keep []match
		for _, m := range d.find(s, o) {
			if sanitize.Overlaps(protected, m.start, m.end) {
				continue
			}
			if len(keep) > 0 && m.start < keep[len(keep)-1].end {
				continue
			}
			keep = append(keep, m)
		}
		if len(keep) > 0 {
			s = replace(s, keep)
			counts[d.kind] += len(keep)
		}
	}
	return s, counts
}

// replace substitutes sorted, disjoint matches in one pass. Offsets are all
// taken from the original string, so no replacement shifts another; this is
// FR-RED-2's guarantee without copying the text once per match.
func replace(s string, ms []match) string {
	if len(ms) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, m := range ms {
		b.WriteString(s[last:m.start])
		b.WriteString(m.repl)
		last = m.end
	}
	b.WriteString(s[last:])
	return b.String()
}

func protectedSpans(s string) [][]int {
	var out [][]int
	for _, sp := range sanitize.Placeholder.FindAllStringIndex(s, -1) {
		if sanitize.DigitGroup(s[sp[0]:sp[1]]) <= maxPlaceholderDigits {
			out = append(out, sp)
		}
	}
	return out
}

// bounded is the lookaround RE2 lacks: the rune before and after a candidate
// must not be a digit (numeric detectors) or a letter or digit (others).
// Numeric detectors match ASCII digits only, so only an ASCII digit extends
// their number: another script's digit beside a card number must not hide it.
func bounded(s string, start, end int, numeric bool) bool {
	adjacent := func(r rune) bool {
		if numeric {
			return r >= '0' && r <= '9'
		}
		return unicode.IsLetter(r) || unicode.IsDigit(r)
	}
	if start > 0 {
		if r, _ := utf8.DecodeLastRuneInString(s[:start]); adjacent(r) {
			return false
		}
	}
	if end < len(s) {
		if r, _ := utf8.DecodeRuneInString(s[end:]); adjacent(r) {
			return false
		}
	}
	return true
}

// simple finds every bounded match of re that valid accepts.
func simple(s string, re *regexp.Regexp, numeric bool, valid func(string) bool, repl string) []match {
	var out []match
	for _, m := range re.FindAllStringIndex(s, -1) {
		if !bounded(s, m[0], m[1], numeric) {
			continue
		}
		if valid != nil && !valid(s[m[0]:m[1]]) {
			continue
		}
		out = append(out, match{m[0], m[1], repl})
	}
	return out
}

// window is how far after a keyword its value may start, in runes.
const window = 40

// gated finds, after each keyword match, the first bounded match of val that
// starts within the window and that valid accepts.
func gated(s string, kw, val *regexp.Regexp, numeric bool, valid func(string) bool, repl string) []match {
	var out []match
	for _, k := range kw.FindAllStringIndex(s, -1) {
		limit := k[1] + runeBytes(s[k[1]:], window)
		end := min(len(s), limit+256)
		for _, m := range val.FindAllStringIndex(s[k[1]:end], -1) {
			start, stop := k[1]+m[0], k[1]+m[1]
			if start > limit {
				break
			}
			if !bounded(s, start, stop, numeric) || (valid != nil && !valid(s[start:stop])) {
				continue
			}
			out = append(out, match{start, stop, repl})
			break
		}
	}
	slices.SortFunc(out, func(a, b match) int { return a.start - b.start })
	return out
}

// runeBytes is the byte length of the first n runes of s.
func runeBytes(s string, n int) int {
	i := 0
	for range n {
		if i >= len(s) {
			break
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return i
}

func digitsOf(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}

func luhn(digits string) bool {
	if digits == "" {
		return false
	}
	sum, double := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}
