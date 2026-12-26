// Package gmail reads a Gmail mailbox over the Gmail REST API, and holds
// the Google token grant Gmail and Google Calendar share.
package gmail

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"
	"golang.org/x/text/encoding/htmlindex"

	"github.com/ftdube/mailcal-mcp/internal/provider"
	"github.com/ftdube/mailcal-mcp/internal/tokenstore"
)

// Name labels this provider in errors and metrics.
const Name = "gmail"

// TokenName labels the Google token Gmail and Google Calendar share.
const TokenName = "google"

// Endpoints and scopes.
const (
	TokenURL = "https://oauth2.googleapis.com/token" // #nosec G101 -- an endpoint, not a credential
	APIURL   = "https://gmail.googleapis.com/gmail/v1"
	Scope    = "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.events.readonly"
)

// Grant returns the one Google token grant, with both read-only scopes.
func Grant(clientID, clientSecret, seed string) tokenstore.Grant {
	return tokenstore.Grant{Name: TokenName, TokenURL: TokenURL, ClientID: clientID, ClientSecret: clientSecret, Scope: Scope, Seed: seed}
}

// MaxConcurrent bounds the per-message fetches of one listing.
const MaxConcurrent = 5

// scanStep is how many messages a listing fetches before it checks whether it
// has enough. The withheld counts cover what was scanned, so a step of one
// would let a caller place a withheld message between two delivered ones, and
// so date it, by varying the limit.
const scanStep = 10

// partDepth is how many nested part levels a listing asks for. A partial
// response has no recursive form, so attachments deeper than this are not
// counted; real messages rarely nest past four.
const partDepth = 12

// listFields asks for headers and the part tree without any body data.
var listFields = func() string {
	parts := "mimeType,filename"
	for range partDepth {
		parts = "mimeType,filename,parts(" + parts + ")"
	}
	return "id,labelIds,internalDate,payload(headers," + parts + ")"
}()

// Client lists and reads the inbox.
type Client struct {
	api  *provider.API
	base string
}

// New returns a client over the shared HTTP client.
func New(client *http.Client, tokens provider.Tokens, rec provider.Recorder) *Client {
	return &Client{api: &provider.API{Name: Name, Client: client, Tokens: tokens, Recorder: rec}, base: APIURL}
}

type part struct {
	MimeType string `json:"mimeType"`
	Filename string `json:"filename"`
	Headers  []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"headers"`
	Body struct {
		Data string `json:"data"`
	} `json:"body"`
	Parts []part `json:"parts"`
}

func (p *part) header(name string) string {
	for _, h := range p.Headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

type gmailMessage struct {
	ID           string   `json:"id"`
	LabelIDs     []string `json:"labelIds"`
	InternalDate string   `json:"internalDate"`
	Payload      part     `json:"payload"`
}

func (m *gmailMessage) received() time.Time {
	ms, err := strconv.ParseInt(m.InternalDate, 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

func (m *gmailMessage) has(label string) bool {
	for _, l := range m.LabelIDs {
		if l == label {
			return true
		}
	}
	return false
}

var words = &mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
	enc, err := htmlindex.Get(charset)
	if err != nil {
		return nil, err
	}
	return enc.NewDecoder().Reader(input), nil
}}

func decodeHeader(v string) string {
	if d, err := words.DecodeHeader(v); err == nil {
		return d
	}
	return v
}

func (m *gmailMessage) message() provider.Message {
	out := provider.Message{
		ID:          m.ID,
		Received:    m.received(),
		Subject:     decodeHeader(m.Payload.header("Subject")),
		Unread:      m.has("UNREAD"),
		Attachments: attachments(&m.Payload, 0),
	}
	from := m.Payload.header("From")
	parser := mail.AddressParser{WordDecoder: words}
	if a, err := parser.Parse(from); err == nil {
		out.FromName, out.FromAddress = a.Name, a.Address
	}
	// An unparsable From keeps neither part: its raw text may hold the
	// full address.
	return out
}

// maxPartDepth bounds every walk of a message's MIME tree, which the
// sender shapes: deeper parts are treated as absent, failing closed.
const maxPartDepth = 32

func attachments(p *part, depth int) int {
	if depth > maxPartDepth {
		return 0
	}
	n := 0
	if p.Filename != "" {
		n++
	}
	for i := range p.Parts {
		n += attachments(&p.Parts[i], depth+1)
	}
	return n
}

// Q builds the search: inbox, the window, unread when asked, and the
// caller's query in parentheses.
func Q(q provider.ListQuery) string {
	s := "in:inbox newer_than:" + strconv.Itoa(q.Days) + "d"
	if q.UnreadOnly {
		s += " is:unread"
	}
	if q.Query != "" {
		s += " (" + q.Query + ")"
	}
	return s
}

// List returns inbox messages received since q.Since, newest first,
// fetching at most MaxConcurrent at a time and scanStep before it checks
// q.Want. A message without the INBOX label or outside the window is dropped
// whatever the search returned.
func (c *Client) List(ctx context.Context, q provider.ListQuery) ([]provider.Message, error) {
	if !provider.BalancedParens(q.Query) {
		return nil, errors.New("query has unbalanced parentheses")
	}
	v := url.Values{"q": {Q(q)}, "maxResults": {strconv.Itoa(q.Max)}}
	var page struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	if err := c.api.GetJSON(ctx, c.base+"/users/me/messages?"+v.Encode(), nil, &page); err != nil {
		return nil, err
	}
	if len(page.Messages) > q.Max {
		page.Messages = page.Messages[:q.Max]
	}
	var out []provider.Message
	readable := 0
	for step := range slices.Chunk(page.Messages, scanStep) {
		got := make([]gmailMessage, len(step))
		g, gctx := errgroup.WithContext(ctx)
		g.SetLimit(MaxConcurrent)
		for i, m := range step {
			g.Go(func() error {
				u := c.base + "/users/me/messages/" + url.PathEscape(m.ID) + "?" + url.Values{"format": {"full"}, "fields": {listFields}}.Encode()
				return c.api.GetJSON(gctx, u, nil, &got[i])
			})
		}
		if err := g.Wait(); err != nil {
			return nil, err
		}
		for i := range got {
			m := &got[i]
			if !m.has("INBOX") || m.received().Before(q.Since) || (q.UnreadOnly && !m.has("UNREAD")) {
				continue
			}
			msg := m.message()
			out = append(out, msg)
			if q.Withheld == nil || !q.Withheld(msg) {
				readable++
			}
		}
		if q.Want > 0 && readable >= q.Want {
			break
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Received.After(out[j].Received) })
	return out, nil
}

// Get reads one inbox message with its body: the MIME tree walked,
// text/html preferred over text/plain, base64url decoded and the charset
// honoured. A message without the INBOX label, whatever its category tab,
// is refused before its body is decoded.
func (c *Client) Get(ctx context.Context, id string) (*provider.Message, error) {
	// The labels are checked before the body is requested, so nothing of a
	// message outside the inbox beyond its labels is downloaded.
	msgURL := c.base + "/users/me/messages/" + url.PathEscape(id)
	var labels gmailMessage
	if err := c.api.GetJSON(ctx, msgURL+"?format=minimal", nil, &labels); err != nil {
		return nil, err
	}
	if !labels.has("INBOX") {
		return nil, provider.ErrNotInInbox
	}
	var m gmailMessage
	if err := c.api.GetJSON(ctx, msgURL+"?format=full", nil, &m); err != nil {
		return nil, err
	}
	// Moved out between the two requests.
	if !m.has("INBOX") {
		return nil, provider.ErrNotInInbox
	}
	out := m.message()
	if p := findBody(&m.Payload, "text/html", 0); p != nil {
		out.BodyHTML = true
		out.Body = decodeBody(p)
	} else if p := findBody(&m.Payload, "text/plain", 0); p != nil {
		out.Body = decodeBody(p)
	}
	return &out, nil
}

// findBody returns the first inline part of the type, depth first.
func findBody(p *part, mimeType string, depth int) *part {
	if depth > maxPartDepth {
		return nil
	}
	if p.Filename == "" && strings.EqualFold(p.MimeType, mimeType) && p.Body.Data != "" {
		return p
	}
	for i := range p.Parts {
		if f := findBody(&p.Parts[i], mimeType, depth+1); f != nil {
			return f
		}
	}
	return nil
}

func decodeBody(p *part) string {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p.Body.Data, "="))
	if err != nil {
		return ""
	}
	charset := "utf-8"
	if _, params, err := mime.ParseMediaType(p.header("Content-Type")); err == nil && params["charset"] != "" {
		charset = params["charset"]
	}
	enc, err := htmlindex.Get(charset)
	if err != nil {
		return strings.ToValidUTF8(string(raw), "�")
	}
	// Outlook.com mail read through Gmail has held UTF-8 under a Latin-1
	// label, so under a label that maps to windows-1252 (ISO-8859-1, US-ASCII
	// and windows-1252 itself) non-ASCII that is valid UTF-8 is read as UTF-8.
	// Accepted cost: Latin-1 text that happens to be valid UTF-8, such as "Ã©",
	// reads as "é"; real Latin-1 accents are almost never valid UTF-8.
	if name, _ := htmlindex.Name(enc); name == "windows-1252" && utf8.Valid(raw) &&
		slices.ContainsFunc(raw, func(b byte) bool { return b >= utf8.RuneSelf }) {
		return string(raw)
	}
	if s, err := enc.NewDecoder().Bytes(raw); err == nil {
		return strings.ToValidUTF8(string(s), "�")
	}
	return strings.ToValidUTF8(string(raw), "�")
}
