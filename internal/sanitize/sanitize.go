package sanitize

import "strings"

// Content is one untrusted field after sanitization: Text is what may be
// delivered once redacted; FlagText is the same content with hidden elements
// and original URLs still present, for the injection flag only.
type Content struct {
	Text     string
	FlagText string
}

// Body sanitizes a message or event body: decode the charset, reduce HTML to
// visible text, normalise, reduce URLs and collapse whitespace. Truncation is
// left to the caller, after redaction.
func Body(raw []byte, charset string, isHTML bool) Content {
	s := Decode(raw, charset)
	visible, all := s, s
	if isHTML {
		visible, all = HTMLText(s)
	}
	return Content{
		Text:     Collapse(ReduceURLs(Normalize(visible))),
		FlagText: Collapse(Normalize(all)),
	}
}

// Field sanitizes a short plain-text field such as a subject, display name,
// title or location.
func Field(s string) Content {
	n := Normalize(s)
	return Content{
		Text:     strings.Join(strings.Fields(ReduceURLs(n)), " "),
		FlagText: strings.Join(strings.Fields(n), " "),
	}
}
