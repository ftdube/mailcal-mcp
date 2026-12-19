package sanitize

import (
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// maxDepth bounds element nesting; deeper content is dropped. Elements past
// it go on a separate overflow stack, so the main stack, and the search for a
// matching end tag, never exceed it.
const maxDepth = 256

// maxOverflow bounds the overflow stack; past it the document is cut off.
const maxOverflow = 1024

// overflowSearch bounds how far down the overflow stack an end tag is matched.
const overflowSearch = 32

// Elements whose content is never visible text.
var dropped = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Head: true, atom.Title: true,
	atom.Noscript: true, atom.Template: true, atom.Svg: true, atom.Math: true,
	atom.Iframe: true, atom.Object: true,
}

// Elements that end a line.
var block = map[atom.Atom]bool{
	atom.P: true, atom.Div: true, atom.Br: true, atom.Li: true, atom.Tr: true,
	atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true, atom.H5: true, atom.H6: true,
	atom.Table: true, atom.Ul: true, atom.Ol: true, atom.Section: true, atom.Article: true,
	atom.Header: true, atom.Footer: true, atom.Blockquote: true, atom.Pre: true, atom.Hr: true,
	atom.Dl: true, atom.Dt: true, atom.Dd: true, atom.Address: true, atom.Center: true,
	atom.Main: true, atom.Nav: true, atom.Aside: true, atom.Figure: true, atom.Form: true,
}

// Elements with no end tag, which must not be pushed on the stack.
var void = map[atom.Atom]bool{
	atom.Area: true, atom.Base: true, atom.Br: true, atom.Col: true, atom.Embed: true,
	atom.Hr: true, atom.Img: true, atom.Input: true, atom.Link: true, atom.Meta: true,
	atom.Param: true, atom.Source: true, atom.Track: true, atom.Wbr: true,
}

type frame struct {
	name   string
	drop   bool // script, style and the like: hidden from both outputs
	hidden bool // hidden by style or attribute: kept for the injection flag only
}

// HTMLText reduces an HTML document to text. visible holds only what a reader
// would see; all also keeps hidden elements and comments, for the injection
// flag, which must see what the reader cannot. Attribute values never appear
// in either. Malformed input never fails: the tokenizer recovers.
func HTMLText(doc string) (visible, all string) {
	z := html.NewTokenizer(strings.NewReader(doc))
	var vis, every strings.Builder
	stack := make([]frame, 0, 32)
	var overflow []string
	dropDepth, hiddenDepth := 0, 0

	newline := func() {
		vis.WriteByte('\n')
		every.WriteByte('\n')
	}
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			// EOF; a strings.Reader cannot fail otherwise.
			return vis.String(), every.String()
		case html.TextToken:
			if len(overflow) > 0 || dropDepth > 0 {
				continue
			}
			t := string(z.Text())
			every.WriteString(t)
			if hiddenDepth == 0 {
				vis.WriteString(t)
			}
		case html.CommentToken:
			if len(overflow) == 0 && dropDepth == 0 {
				every.WriteString(" " + string(z.Text()) + " ")
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			a := atom.Lookup(name)
			hide := false
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				switch string(k) {
				case "style":
					hide = hide || hiddenStyle(string(v))
				case "hidden":
					hide = true
				case "aria-hidden":
					hide = hide || strings.EqualFold(strings.TrimSpace(string(v)), "true")
				}
			}
			if block[a] && len(overflow) == 0 {
				newline()
			} else if (a == atom.Td || a == atom.Th) && len(overflow) == 0 {
				vis.WriteByte(' ')
				every.WriteByte(' ')
			}
			// HTML ignores the self-closing slash on non-void elements, so
			// `<div hidden/>` opens a hidden element; only foreign roots
			// (svg, math) really close themselves.
			if void[a] || (tt == html.SelfClosingTagToken && (a == atom.Svg || a == atom.Math)) {
				continue
			}
			if len(overflow) > 0 || len(stack) >= maxDepth {
				if len(overflow) >= maxOverflow {
					// Fail closed: the rest of the document is dropped
					// rather than holding unbounded state for it.
					return vis.String(), every.String()
				}
				overflow = append(overflow, string(name))
				continue
			}
			f := frame{name: string(name), drop: dropped[a], hidden: hide}
			stack = append(stack, f)
			if f.drop {
				dropDepth++
			}
			if f.hidden {
				hiddenDepth++
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if len(overflow) > 0 {
				// Only a matching end tag closes an element past the depth
				// limit; the search is bounded so it stays linear.
				for i := len(overflow) - 1; i >= 0 && i >= len(overflow)-overflowSearch; i-- {
					if overflow[i] == string(name) {
						overflow = overflow[:i]
						break
					}
				}
				continue
			}
			if block[atom.Lookup(name)] {
				newline()
			}
			// Pop to the matching element; an end tag with no match is ignored.
			for i := len(stack) - 1; i >= 0; i-- {
				if stack[i].name != string(name) {
					continue
				}
				for _, f := range stack[i:] {
					if f.drop {
						dropDepth--
					}
					if f.hidden {
						hiddenDepth--
					}
				}
				stack = stack[:i]
				break
			}
		}
	}
}

var (
	// A comment, or an unterminated one running to the end.
	cssComment = regexp.MustCompile(`(?s)/\*.*?(?:\*/|$)`)
	cssNumber  = regexp.MustCompile(`^(-?(?:\d+\.?\d*|\.\d+))([a-z%]*)$`)
)

// hiddenStyle reports whether an inline style hides its element: removed,
// invisible, transparent, sized to nothing or moved far off screen.
func hiddenStyle(style string) bool {
	// Browsers ignore comments anywhere in a declaration: display:/**/none.
	style = cssComment.ReplaceAllString(style, " ")
	for _, decl := range strings.Split(style, ";") {
		prop, val, ok := strings.Cut(decl, ":")
		if !ok {
			continue
		}
		prop = strings.ToLower(strings.TrimSpace(prop))
		// Whitespace first, so `none ! important` loses its suffix too.
		val = strings.Join(strings.Fields(strings.ToLower(val)), "")
		val = strings.TrimSuffix(val, "!important")
		switch prop {
		case "display":
			if val == "none" {
				return true
			}
		case "visibility":
			if val == "hidden" || val == "collapse" {
				return true
			}
		case "color":
			if val == "transparent" {
				return true
			}
		case "opacity":
			if n, _, ok := cssLength(val); ok && n <= 0 {
				return true
			}
		case "font-size":
			if px, ok := cssPixels(val); ok && px < 2 {
				return true
			}
		case "height", "max-height", "width", "max-width":
			if px, ok := cssPixels(val); ok && px <= 0 {
				return true
			}
		case "left", "top", "text-indent":
			if px, ok := cssPixels(val); ok && px < -999 {
				return true
			}
		}
	}
	return false
}

func cssLength(v string) (float64, string, bool) {
	m := cssNumber.FindStringSubmatch(v)
	if m == nil {
		return 0, "", false
	}
	n, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, "", false
	}
	return n, m[2], true
}

// cssPixels converts a length to pixels at the default 16px font size.
// Percentages and unknown units are not judged.
func cssPixels(v string) (float64, bool) {
	n, unit, ok := cssLength(v)
	if !ok {
		return 0, false
	}
	switch unit {
	case "", "px":
		return n, true
	case "pt":
		return n * 4 / 3, true
	case "em", "rem":
		return n * 16, true
	default:
		if n == 0 {
			return 0, true
		}
		return 0, false
	}
}
