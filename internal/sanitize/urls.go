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
	schemeURL = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^\s<>"'\x60]*`)
	// A scheme-less www. host, or a host (labels ending in an alphabetic TLD)
	// followed by a path.
	barehostURL = regexp.MustCompile(`(?i)(?:www\.[a-z0-9\-]+(?:\.[a-z0-9\-]+)*|[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,}/)[^\s<>"'\x60]*`)
	hostPart    = regexp.MustCompile(`(?i)^(?:www\.)?[a-z0-9\-.]+`)
	trailPunct  = ".,;:!?)]}'\"»"
)

// ReduceURLs replaces every URL with [link: <host>]: the host lowercased,
// userinfo, port, path, query and fragment removed, so no URL can carry data
// out through the model. A domain right after `@` is an email address and is
// left for redaction.
func ReduceURLs(s string) string {
	// A scheme URL is reduced even when glued to a word; a bare host is
	// not, since it may be part of an email address or a version number.
	s = replaceURLs(s, schemeURL, hostOfSchemeURL, false)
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
		raw := strings.TrimRight(s[start:end], trailPunct)
		if raw == "" {
			continue
		}
		end = start + len(raw)
		b.WriteString(s[last:start])
		if h := host(raw); h != "" {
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

// Overlaps reports whether [start, end) meets any of spans, which must be
// sorted and disjoint, as FindAllStringIndex returns them.
func Overlaps(spans [][]int, start, end int) bool {
	i, _ := slices.BinarySearchFunc(spans, start, func(sp []int, t int) int { return sp[1] - t - 1 })
	return i < len(spans) && spans[i][0] < end
}
