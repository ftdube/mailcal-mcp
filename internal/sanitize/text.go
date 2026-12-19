// Package sanitize turns untrusted mail and calendar content into plain,
// normalised text: visible HTML text only, URLs reduced to their host,
// whitespace collapsed and long bodies truncated.
package sanitize

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/unicode/norm"
)

// Normalize applies NFKC, then removes every rune of category Cf (zero-width,
// bidi controls, tag characters), so look-alike and hidden characters cannot
// split a keyword or pattern. Invalid UTF-8 is replaced first.
func Normalize(s string) string {
	s = norm.NFKC.String(strings.ToValidUTF8(s, "�"))
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// Decode converts body from its declared charset to UTF-8. An empty or
// unknown charset is read as UTF-8, invalid bytes replaced.
func Decode(body []byte, charset string) string {
	if cs := strings.TrimSpace(strings.ToLower(charset)); cs != "" && cs != "utf-8" && cs != "utf8" {
		if enc, err := htmlindex.Get(cs); err == nil {
			if out, err := enc.NewDecoder().Bytes(body); err == nil {
				return strings.ToValidUTF8(string(out), "�")
			}
		}
	}
	return strings.ToValidUTF8(string(body), "�")
}

var (
	spaceRun   = regexp.MustCompile(`[ \t\f\v\r\x{00A0}]+`)
	spaceAtEOL = regexp.MustCompile(` ?\n ?`)
	newlineRun = regexp.MustCompile(`\n{3,}`)
)

// Collapse folds runs of spaces and tabs to one space, more than two
// newlines to two, and trims the ends.
func Collapse(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = spaceRun.ReplaceAllString(s, " ")
	s = spaceAtEOL.ReplaceAllString(s, "\n")
	s = newlineRun.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

// Placeholder matches the tokens redaction and URL reduction produce:
// [UPPER-CASE], [EMAIL@domain], [link: host] and [link]. Text inside one is
// never redacted again and never split by truncation.
var Placeholder = regexp.MustCompile(`\[(?:[A-Z][A-Z-]*(?:@[^\]\s]+)?|link(?:: [^\]\s]*)?)\]`)

// Truncate cuts s to at most limit runes, on a word boundary, never inside a
// rune or a placeholder, and appends a marker naming how many runes were cut.
// It runs after redaction, so it never splits an identifier a detector has
// not seen.
func Truncate(s string, limit int) string {
	total := utf8.RuneCountInString(s)
	if limit <= 0 || total <= limit {
		return s
	}
	cut := byteOffset(s, limit)
	for _, span := range Placeholder.FindAllStringIndex(s, -1) {
		if span[0] < cut && cut < span[1] {
			cut = span[0]
			break
		}
	}
	// Back up to the last whitespace at or before the cut, unless the cut
	// already sits on one; a single word longer than the limit is cut hard.
	if cut < len(s) && !isSpaceAt(s, cut) {
		if i := strings.LastIndexFunc(s[:cut], unicode.IsSpace); i > 0 {
			cut = i
		}
	}
	kept := strings.TrimRightFunc(s[:cut], unicode.IsSpace)
	more := total - utf8.RuneCountInString(kept)
	return kept + " [truncated: " + strconv.Itoa(more) + " more characters]"
}

func byteOffset(s string, runes int) int {
	n := 0
	for i := range s {
		if n == runes {
			return i
		}
		n++
	}
	return len(s)
}

func isSpaceAt(s string, i int) bool {
	r, _ := utf8.DecodeRuneInString(s[i:])
	return unicode.IsSpace(r)
}
