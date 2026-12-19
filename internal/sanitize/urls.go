package sanitize

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// A URL with a scheme, up to whitespace or a character that cannot be in
	// an unquoted URL.
	schemeURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^\s<>"\x60]*`)
	// A scheme-less www. host, or a host (labels, internationalised ones
	// included, ending in an alphabetic TLD) or IPv4 address followed by a
	// path.
	barehostURL = regexp.MustCompile(`(?i)(?:www\.[\p{L}\p{N}\-]+(?:\.[\p{L}\p{N}\-]+)*|(?:[\p{L}\p{N}\-]+(?:\.[\p{L}\p{N}\-]+)*\.\p{L}{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?/)[^\s<>"\x60]*`)
	// A URI with no authority (data:, javascript:, mailto: ...): no host to
	// keep, so it becomes [link].
	opaqueURL = regexp.MustCompile(`(?i)(?:data|javascript|vbscript|mailto|tel|sms|file|blob|about|intent|cid):[^\s<>"\x60]+`)
	// Any other scheme without an authority (magnet:?xt=...): its payload
	// starts with ? or / or carries a parameter, which ordinary field:value
	// text does not.
	genericOpaqueURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]{1,31}:(?:[?/][^\s<>"\x60]*|[^\s<>"\x60=]*=[^\s<>"\x60]*)`)
	hostPart         = regexp.MustCompile(`(?i)^(?:www\.)?[\p{L}\p{N}\-.]+`)
	trailPunct       = ".,;:!?)]}'\"»"
)

// ReduceURLs replaces every URL with [link: <host>]: the host lowercased,
// userinfo, port, path, query and fragment removed, so no URL can carry data
// out through the model. A domain right after `@` is an email address and is
// left for redaction.
func ReduceURLs(s string) string {
	// A scheme URL is reduced even when glued to a word; a bare host is
	// not, since it may be part of an email address or a version number.
	s = neutralize(s)
	s = replaceURLs(s, schemeURL, hostOfSchemeURL, false)
	s = replaceURLs(s, opaqueURL, noHost, true)
	s = replaceURLs(s, genericOpaqueURL, noHost, true)
	return replaceURLs(s, barehostURL, hostOfBareURL, true)
}

func replaceURLs(s string, re *regexp.Regexp, host func(string) string, standalone bool) string {
	var b strings.Builder
	last := 0
	protected := Placeholder.FindAllStringIndex(s, -1)
	for _, m := range re.FindAllStringIndex(s, -1) {
		start, end := m[0], m[1]
		if start < last || Overlaps(protected, start, end) {
			continue
		}
		if standalone && start > 0 {
			prev, _ := utf8.DecodeLastRuneInString(s[:start])
			// Inside a word or an email address.
			if prev == '@' || prev == '.' || prev == '-' || unicode.IsLetter(prev) || unicode.IsDigit(prev) {
				continue
			}
		}
		raw := trimURL(s[start:end])
		if raw == "" {
			continue
		}
		end = start + len(raw)
		b.WriteString(s[last:start])
		// A host holding nine or more digits may itself be an identifier
		// (a card or account number as a subdomain): drop it.
		if h := host(raw); h != "" && DigitGroup(h) < 9 {
			b.WriteString("[link: " + h + "]")
		} else {
			b.WriteString("[link]")
		}
		last = end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func hostOfSchemeURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return cleanHost(u.Hostname())
	}
	// Unparseable: take what follows the scheme, drop userinfo and the rest.
	rest := raw[strings.Index(raw, "://")+3:]
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	return cleanHost(hostPart.FindString(rest))
}

func hostOfBareURL(raw string) string {
	return cleanHost(hostPart.FindString(raw))
}

func cleanHost(h string) string {
	h = strings.Trim(strings.ToLower(h), ".-")
	// Only host characters survive, so a placeholder can never hold a path.
	return strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == ':' || (r > utf8.RuneSelf && unicode.IsLetter(r)) {
			return r
		}
		return -1
	}, h)
}

func noHost(string) string { return "" }

// trimURL drops trailing punctuation, keeping a closing parenthesis that
// balances one inside the URL.
func trimURL(raw string) string {
	for raw != "" {
		r, size := utf8.DecodeLastRuneInString(raw)
		if !strings.ContainsRune(trailPunct, r) {
			break
		}
		if r == ')' && strings.Count(raw, "(") >= strings.Count(raw, ")") {
			break
		}
		raw = raw[:len(raw)-size]
	}
	return raw
}

// DigitGroup returns the most digits in one group of s, where a group is
// digits joined only by single spaces, hyphens or dots, as identifiers are
// written: 4532-0151-1283-0366 is one group of 16, a1b2c3 three of 1.
func DigitGroup(s string) int {
	best, n := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			n++
			best = max(best, n)
		case (c == '-' || c == ' ' || c == '.') && n > 0 && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9':
		default:
			n = 0
		}
	}
	return best
}

// neutralize turns placeholder lookalikes already in the source text into
// parentheses, so later stages never mistake them for their own output and
// skip what they hold.
func neutralize(s string) string {
	return Placeholder.ReplaceAllStringFunc(s, func(m string) string {
		return "(" + m[1:len(m)-1] + ")"
	})
}

// Overlaps reports whether [start, end) meets any of spans, which must be
// sorted and disjoint, as FindAllStringIndex returns them.
func Overlaps(spans [][]int, start, end int) bool {
	i, _ := slices.BinarySearchFunc(spans, start, func(sp []int, t int) int { return sp[1] - t - 1 })
	return i < len(spans) && spans[i][0] < end
}
