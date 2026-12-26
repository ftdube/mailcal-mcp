package gmail

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/provider"
	"github.com/ftdube/mailcal-mcp/internal/tokenstore"
)

type staticTokens struct{}

func (staticTokens) Token(context.Context) (string, error)           { return "t", nil }
func (staticTokens) Refresh(context.Context, string) (string, error) { return "t", nil }

var now = time.Now()

func b64(s string) string { return base64.URLEncoding.EncodeToString([]byte(s)) }

type fake struct {
	srv     *httptest.Server
	mu      sync.Mutex
	queries []url.Values
	paths   []string
	active  atomic.Int32
	peak    atomic.Int32
	list    []string
	msgs    map[string]map[string]any
	refuse  atomic.Int32 // message fetches still to refuse as rate limited
}

func newFake(t *testing.T) (*fake, *Client) {
	t.Helper()
	f := &fake{msgs: map[string]map[string]any{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.queries = append(f.queries, r.URL.Query())
		f.paths = append(f.paths, r.URL.EscapedPath())
		f.mu.Unlock()
		if r.URL.Path == "/users/me/messages" {
			var ids []map[string]string
			for _, id := range f.list {
				ids = append(ids, map[string]string{"id": id})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"messages": ids})
			return
		}
		n := f.active.Add(1)
		for {
			p := f.peak.Load()
			if n <= p || f.peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		f.active.Add(-1)
		if f.refuse.Add(-1) >= 0 {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":"rateLimitExceeded"}]}}`)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/users/me/messages/")
		m, ok := f.msgs[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(m)
	}))
	t.Cleanup(f.srv.Close)
	c := New(f.srv.Client(), staticTokens{}, nil)
	c.base = f.srv.URL
	return f, c
}

func (f *fake) add(id string, received time.Time, labels ...string) {
	f.list = append(f.list, id)
	f.msgs[id] = map[string]any{
		"id": id, "labelIds": labels, "internalDate": strconv.FormatInt(received.UnixMilli(), 10),
		"payload": map[string]any{
			"mimeType": "multipart/mixed",
			"headers": []map[string]string{
				{"name": "From", "value": "=?UTF-8?Q?Ren=C3=A9e?= <renee@Sender.Example>"},
				{"name": "To", "value": "me@example.com"},
				{"name": "Subject", "value": "=?ISO-8859-1?Q?caf=E9?= " + id},
			},
			"parts": []any{
				map[string]any{"mimeType": "text/plain", "body": map[string]string{"data": b64("plain")}},
				map[string]any{"mimeType": "application/pdf", "filename": "a.pdf"},
				map[string]any{"mimeType": "multipart/mixed", "parts": []any{map[string]any{"mimeType": "image/png", "filename": "b.png"}}},
			},
		},
	}
}

// BRD: FR-PROV-2
func TestSharedGoogleGrant(t *testing.T) {
	if Scope != "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.events.readonly" || !strings.HasPrefix(TokenURL, "https://oauth2.googleapis.com/") {
		t.Errorf("scope %q, endpoint %s", Scope, TokenURL)
	}
	var mu sync.Mutex
	var forms []url.Values
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		forms = append(forms, r.PostForm)
		mu.Unlock()
		_, _ = io.WriteString(w, `{"access_token":"a","expires_in":3600}`)
	}))
	defer idp.Close()
	g := Grant("g-client", "g-secret", "seed")
	g.TokenURL = idp.URL
	s := tokenstore.New(t.TempDir(), []tokenstore.Grant{g}, idp.Client(), nil, nil)
	// Gmail and Calendar draw on the one entry: one refresh serves both.
	for range 2 {
		if _, err := s.For(TokenName).Token(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(forms) != 1 {
		t.Fatalf("%d refreshes", len(forms))
	}
	f := forms[0]
	if f.Get("scope") != Scope || f.Get("client_id") != "g-client" || f.Get("client_secret") != "g-secret" || f.Get("refresh_token") != "seed" {
		t.Errorf("form %v", f)
	}
}

// BRD: FR-PROV-9
func TestMetadataFetchesRunFiveAtATime(t *testing.T) {
	f, c := newFake(t)
	for i := range 25 {
		f.add(fmt.Sprint("m", i), now.Add(-time.Duration(i)*time.Minute), "INBOX")
	}
	got, err := c.List(context.Background(), provider.ListQuery{Since: now.Add(-time.Hour), Days: 1, Max: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 25 || f.peak.Load() > MaxConcurrent || f.peak.Load() < 2 || MaxConcurrent != 5 {
		t.Errorf("%d messages, peak %d", len(got), f.peak.Load())
	}
}

// BRD: FR-PROV-12
func TestOneRefusedFetchDoesNotFailTheListing(t *testing.T) {
	f, c := newFake(t)
	for i := range 25 {
		f.add(fmt.Sprint("m", i), now.Add(-time.Duration(i)*time.Minute), "INBOX")
	}
	f.refuse.Store(1)
	got, err := c.List(context.Background(), provider.ListQuery{Since: now.Add(-time.Hour), Days: 1, Max: 50})
	if err != nil || len(got) != 25 {
		t.Errorf("%d messages, err %v", len(got), err)
	}
}

// BRD: FR-LIST-3
func TestListStopsOnceEnoughAreReadable(t *testing.T) {
	withheld := func(ids ...string) func(provider.Message) bool {
		return func(m provider.Message) bool { return slices.Contains(ids, m.ID) }
	}
	for name, tc := range map[string]struct {
		want     int
		withheld func(provider.Message) bool
		fetched  int
	}{
		"within a step":              {1, nil, 10},
		"a full step":                {10, nil, 10},
		"past a step":                {11, nil, 20},
		"the default limit":          {25, nil, 30},
		"withheld do not count":      {10, withheld("m3"), 20},
		"withheld last do not count": {20, withheld("m0", "m19"), 30},
		"never enough":               {50, nil, 45},
		"all withheld":               {1, func(provider.Message) bool { return true }, 45},
		"no want scans all":          {0, nil, 45},
	} {
		f, c := newFake(t)
		for i := range 45 {
			f.add(fmt.Sprint("m", i), now.Add(-time.Duration(i)*time.Minute), "INBOX")
		}
		got, err := c.List(context.Background(), provider.ListQuery{Since: now.Add(-time.Hour), Days: 1, Max: 50, Want: tc.want, Withheld: tc.withheld})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		f.mu.Lock()
		fetched := len(f.paths) - 1
		f.mu.Unlock()
		// Withheld messages come back too, for the caller to count.
		if fetched != tc.fetched || len(got) != tc.fetched || got[0].ID != "m0" {
			t.Errorf("%s: %d fetched, %d returned, want %d", name, fetched, len(got), tc.fetched)
		}
	}

	// A message the filters drop does not count either.
	f, c := newFake(t)
	for i := range 20 {
		label := "INBOX"
		if i == 0 {
			label = "SENT"
		}
		f.add(fmt.Sprint("m", i), now.Add(-time.Duration(i)*time.Minute), label)
	}
	if got, err := c.List(context.Background(), provider.ListQuery{Since: now.Add(-time.Hour), Days: 1, Max: 50, Want: 10}); err != nil || len(got) != 19 {
		t.Errorf("%d messages, err %v", len(got), err)
	}
}

// BRD: FR-LIST-9
func TestListQueryAndFilters(t *testing.T) {
	for _, tc := range []struct {
		q    provider.ListQuery
		want string
	}{
		{provider.ListQuery{Days: 7}, "in:inbox newer_than:7d"},
		{provider.ListQuery{Days: 3, UnreadOnly: true}, "in:inbox newer_than:3d is:unread"},
		{provider.ListQuery{Days: 7, Query: "from:a.example"}, "in:inbox newer_than:7d (from:a.example)"},
		{provider.ListQuery{Days: 1, UnreadOnly: true, Query: "invoice OR receipt"}, "in:inbox newer_than:1d is:unread (invoice OR receipt)"},
	} {
		if got := Q(tc.q); got != tc.want {
			t.Errorf("Q = %q, want %q", got, tc.want)
		}
	}

	f, c := newFake(t)
	f.add("new", now.Add(-time.Hour), "INBOX", "UNREAD")
	f.add("read", now.Add(-30*time.Minute), "INBOX")
	f.add("archived", now.Add(-time.Hour), "CATEGORY_UPDATES")
	f.add("old", now.Add(-9*24*time.Hour), "INBOX", "UNREAD")
	got, err := c.List(context.Background(), provider.ListQuery{Since: now.Add(-7 * 24 * time.Hour), Days: 7, Max: 3, Query: "from:a.example"})
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	q := f.queries[0]
	fetched := len(f.paths) - 1
	f.mu.Unlock()
	if q.Get("q") != "in:inbox newer_than:7d (from:a.example)" || q.Get("maxResults") != "3" || fetched != 3 {
		t.Errorf("list query %v, %d fetched", q, fetched)
	}
	if len(got) != 2 || got[0].ID != "read" || got[1].ID != "new" {
		t.Fatalf("got %+v", got)
	}
	m := got[1]
	if m.FromName != "Renée" || m.FromAddress != "renee@Sender.Example" || m.Subject != "café new" || !m.Unread || m.Attachments != 2 {
		t.Errorf("message %+v", m)
	}
	if got, _ := c.List(context.Background(), provider.ListQuery{Since: now.Add(-7 * 24 * time.Hour), Days: 7, Max: 5, UnreadOnly: true}); len(got) != 1 || got[0].ID != "new" {
		t.Errorf("unread: %+v", got)
	}
	if _, err := c.List(context.Background(), provider.ListQuery{Days: 7, Max: 5, Query: "a) OR (b"}); err == nil {
		t.Error("unbalanced query accepted")
	}
	f.list = append(f.list, "missing")
	if _, err := c.List(context.Background(), provider.ListQuery{Days: 7, Max: 10}); err == nil {
		t.Error("a failed fetch was ignored")
	}
}

func message(payload map[string]any) map[string]any {
	return map[string]any{"id": "x", "labelIds": []string{"INBOX"}, "internalDate": "0", "payload": payload}
}

// BRD: FR-READ-5
func TestBodyDecoding(t *testing.T) {
	latin1 := string([]byte{'<', 'p', '>', 'c', 'a', 'f', 0xe9, '<', '/', 'p', '>'})
	for name, tc := range map[string]struct {
		payload map[string]any
		body    string
		html    bool
	}{
		"nested alternative, html preferred": {map[string]any{
			"mimeType": "multipart/mixed",
			"headers":  []map[string]string{{"name": "From", "value": "not an address"}},
			"parts": []any{
				map[string]any{"mimeType": "multipart/alternative", "parts": []any{
					map[string]any{"mimeType": "text/plain", "body": map[string]string{"data": b64("plain")}},
					map[string]any{"mimeType": "multipart/related", "parts": []any{
						map[string]any{"mimeType": "text/html", "headers": []map[string]string{{"name": "Content-Type", "value": `text/html; charset="ISO-8859-1"`}}, "body": map[string]string{"data": b64(latin1)}},
					}},
				}},
				map[string]any{"mimeType": "text/html", "filename": "attached.html", "body": map[string]string{"data": b64("<p>attachment</p>")}},
			},
		}, "<p>café</p>", true},
		"plain only, unpadded":                       {map[string]any{"mimeType": "text/plain", "body": map[string]string{"data": base64.RawURLEncoding.EncodeToString([]byte("héllo?>"))}}, "héllo?>", false},
		"utf-8 under a latin-1 label":                {map[string]any{"mimeType": "text/html", "headers": []map[string]string{{"name": "Content-Type", "value": `text/html; charset="iso-8859-1"`}}, "body": map[string]string{"data": b64("<p>récapitulatif</p>")}}, "<p>récapitulatif</p>", true},
		"latin-1 that is valid utf-8, accepted cost": {map[string]any{"mimeType": "text/plain", "headers": []map[string]string{{"name": "Content-Type", "value": "text/plain; charset=iso-8859-1"}}, "body": map[string]string{"data": b64("\xc3\xa9")}}, "é", false},
		"other label honoured though valid utf-8":    {map[string]any{"mimeType": "text/plain", "headers": []map[string]string{{"name": "Content-Type", "value": "text/plain; charset=iso-8859-15"}}, "body": map[string]string{"data": b64("\xc3\xa4")}}, "Ã€", false},
		"7-bit charset":                              {map[string]any{"mimeType": "text/plain", "headers": []map[string]string{{"name": "Content-Type", "value": "text/plain; charset=iso-2022-jp"}}, "body": map[string]string{"data": b64("\x1b$B$3$s\x1b(B")}}, "こん", false},
		"unknown charset":                            {map[string]any{"mimeType": "text/plain", "headers": []map[string]string{{"name": "Content-Type", "value": "text/plain; charset=x-nothing"}}, "body": map[string]string{"data": b64("ok\xff")}}, "ok�", false},
		"bad base64":                                 {map[string]any{"mimeType": "text/plain", "body": map[string]string{"data": "!!"}}, "", false},
		"no body":                                    {map[string]any{"mimeType": "multipart/mixed"}, "", false},
	} {
		f, c := newFake(t)
		f.msgs["x"] = message(tc.payload)
		m, err := c.Get(context.Background(), "x")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m.Body != tc.body || m.BodyHTML != tc.html {
			t.Errorf("%s: body %q html %v", name, m.Body, m.BodyHTML)
		}
		f.mu.Lock()
		if len(f.queries) != 2 || f.queries[0].Get("format") != "minimal" || f.queries[1].Get("format") != "full" {
			t.Errorf("%s: requests %v", name, f.queries)
		}
		f.mu.Unlock()
	}
	f, c := newFake(t)
	f.msgs["x"] = message(map[string]any{"headers": []map[string]string{{"name": "From", "value": "=?bogus?Q?x?= <"}}})
	if m, err := c.Get(context.Background(), "x"); err != nil || m.FromName != "" || m.FromAddress != "" {
		t.Errorf("undecodable From: %+v %v", m, err)
	}
	if _, err := c.Get(context.Background(), "nope"); err == nil {
		t.Error("missing message read")
	}
}

// BRD: FR-READ-6
func TestGetRefusesOutsideInbox(t *testing.T) {
	f, c := newFake(t)
	for id, labels := range map[string][]string{
		"archived": {"CATEGORY_UPDATES"},
		"sent":     {"SENT"},
		"spam":     {"SPAM"},
		"promo":    {"INBOX", "CATEGORY_PROMOTIONS"},
		"social":   {"INBOX", "CATEGORY_SOCIAL", "UNREAD"},
	} {
		f.add(id, now, labels...)
	}
	for _, id := range []string{"archived", "sent", "spam"} {
		if m, err := c.Get(context.Background(), id); !errors.Is(err, provider.ErrNotInInbox) || m != nil {
			t.Errorf("%s: %+v %v", id, m, err)
		}
	}
	// Refused before the body was ever requested.
	f.mu.Lock()
	for _, q := range f.queries {
		if q.Get("format") != "minimal" {
			t.Errorf("a refused message was fetched with %v", q)
		}
	}
	f.mu.Unlock()
	for _, id := range []string{"promo", "social"} {
		if m, err := c.Get(context.Background(), id); err != nil || m.Body != "plain" {
			t.Errorf("%s: %+v %v", id, m, err)
		}
	}
}

func TestMalformedFromKeepsNoAddress(t *testing.T) {
	f, c := newFake(t)
	f.msgs["x"] = message(map[string]any{"headers": []map[string]string{{"name": "From", "value": "Name <person@example.com"}}})
	m, err := c.Get(context.Background(), "x")
	if err != nil || m.FromName != "" || m.FromAddress != "" {
		t.Errorf("%+v %v", m, err)
	}
}

func TestDeepAttachmentsCounted(t *testing.T) {
	p := map[string]any{"mimeType": "application/pdf", "filename": "deep.pdf"}
	for range 8 {
		p = map[string]any{"mimeType": "multipart/mixed", "parts": []any{p}}
	}
	f, c := newFake(t)
	f.msgs["x"] = message(p)
	if m, err := c.Get(context.Background(), "x"); err != nil || m.Attachments != 1 {
		t.Errorf("%+v %v", m, err)
	}
	if strings.Count(listFields, "parts(") != partDepth || strings.Contains(listFields, "body") || strings.Contains(listFields, "data") || strings.Contains(listFields, "snippet") {
		t.Errorf("fields %s", listFields)
	}
}

func TestMIMEWalkIsBounded(t *testing.T) {
	nest := func(levels int, leaf map[string]any) map[string]any {
		p := leaf
		for range levels {
			p = map[string]any{"mimeType": "multipart/mixed", "parts": []any{p}}
		}
		return p
	}
	html := map[string]any{"mimeType": "text/html", "body": map[string]string{"data": b64("<p>deep</p>")}}
	pdf := map[string]any{"mimeType": "application/pdf", "filename": "deep.pdf"}
	for levels, want := range map[int]string{maxPartDepth: "<p>deep</p>", maxPartDepth + 1: "", 1000: ""} {
		f, c := newFake(t)
		f.msgs["x"] = message(map[string]any{"mimeType": "multipart/mixed", "parts": []any{nest(levels-1, html), nest(levels-1, pdf)}})
		m, err := c.Get(context.Background(), "x")
		if err != nil {
			t.Fatalf("%d levels: %v", levels, err)
		}
		if m.Body != want || (want == "") != (m.Attachments == 0) {
			t.Errorf("%d levels: body %q, %d attachments", levels, m.Body, m.Attachments)
		}
	}
}

func TestReceivedParsing(t *testing.T) {
	if !(&gmailMessage{InternalDate: "junk"}).received().IsZero() {
		t.Error("junk date parsed")
	}
}
