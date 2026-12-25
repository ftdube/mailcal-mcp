package outlook

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/provider"
	"github.com/ftdube/mailcal-mcp/internal/tokenstore"
)

type staticTokens struct{}

func (staticTokens) Token(context.Context) (string, error)           { return "t", nil }
func (staticTokens) Refresh(context.Context, string) (string, error) { return "t", nil }

var now = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

type graph struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []*http.Request
}

func msg(id, folder string, received time.Time, read bool) map[string]any {
	return map[string]any{
		"id": id, "receivedDateTime": received.Format(time.RFC3339), "subject": "s-" + id, "isRead": read,
		"parentFolderId": folder, "from": map[string]any{"emailAddress": map[string]string{"name": "N", "address": "a@Sender.Example"}},
		"toRecipients": []any{map[string]any{"emailAddress": map[string]string{"address": "me@example.com"}}},
		"attachments":  []any{map[string]string{"id": "x"}, map[string]string{"id": "y"}},
	}
}

func newGraph(t *testing.T) (*graph, *Client) {
	t.Helper()
	g := &graph{}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		g.reqs = append(g.reqs, r)
		g.mu.Unlock()
		switch {
		case r.URL.Path == "/me/mailFolders/inbox":
			_, _ = io.WriteString(w, `{"id":"INBOX-ID"}`)
		case r.URL.Path == "/me/mailFolders/inbox/messages":
			_ = json.NewEncoder(w).Encode(map[string]any{"value": []any{
				msg("old", "INBOX-ID", now.Add(-10*24*time.Hour), false),
				msg("a", "INBOX-ID", now.Add(-2*time.Hour), true),
				msg("b", "INBOX-ID", now.Add(-1*time.Hour), false),
				msg("archived", "ARCHIVE-ID", now.Add(-3*time.Hour), false),
			}})
		case strings.HasPrefix(r.URL.Path, "/me/messages/"):
			folder := "INBOX-ID"
			if strings.HasSuffix(r.URL.Path, "/archived") {
				folder = "ARCHIVE-ID"
			}
			m := msg("m", folder, now, false)
			m["body"] = map[string]string{"contentType": "html", "content": "<p>hi</p>"}
			_ = json.NewEncoder(w).Encode(m)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(g.srv.Close)
	c := New(g.srv.Client(), staticTokens{}, nil)
	c.base = g.srv.URL
	return g, c
}

func (g *graph) last() *http.Request {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reqs[len(g.reqs)-1]
}

// BRD: FR-PROV-1
func TestTokenGrant(t *testing.T) {
	if !strings.HasPrefix(TokenURL, "https://login.microsoftonline.com/consumers/") || Scope != "offline_access Mail.Read" {
		t.Errorf("endpoint %s, scope %q", TokenURL, Scope)
	}
	var form url.Values
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		_, _ = io.WriteString(w, `{"access_token":"a","expires_in":3600}`)
	}))
	defer idp.Close()
	g := Grant("ms-client", "seed")
	if g.Name != Name || g.ClientSecret != "" {
		t.Errorf("grant %+v", g)
	}
	g.TokenURL = idp.URL
	if _, err := tokenstore.New(t.TempDir(), []tokenstore.Grant{g}, idp.Client(), nil, nil).For(Name).Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	if form.Get("scope") != "offline_access Mail.Read" || form.Get("client_id") != "ms-client" || form.Has("client_secret") {
		t.Errorf("form %v", form)
	}
}

// BRD: FR-LIST-8
func TestListShapes(t *testing.T) {
	g, c := newGraph(t)
	since := now.Add(-7 * 24 * time.Hour)
	got, err := c.List(context.Background(), provider.ListQuery{Since: since, Days: 7, Max: 25})
	if err != nil {
		t.Fatal(err)
	}
	r := g.last()
	q := r.URL.Query()
	if r.URL.Path != "/me/mailFolders/inbox/messages" || q.Get("$filter") != "receivedDateTime ge 2026-12-12T12:00:00Z" ||
		q.Get("$orderby") != "receivedDateTime desc" || q.Get("$top") != "25" || q.Has("$search") || strings.Contains(q.Get("$select"), "bodyPreview") {
		t.Errorf("no-query request %s", r.URL)
	}
	if len(got) != 2 || got[0].ID != "b" || got[1].ID != "a" {
		t.Fatalf("got %+v", got)
	}
	m := got[0]
	if m.FromName != "N" || m.FromAddress != "a@Sender.Example" || m.Subject != "s-b" || !m.Unread || m.Attachments != 2 || m.Body != "" {
		t.Errorf("message %+v", m)
	}

	if _, err := c.List(context.Background(), provider.ListQuery{Since: since, Max: 25, UnreadOnly: true}); err != nil {
		t.Fatal(err)
	}
	if f := g.last().URL.Query().Get("$filter"); !strings.HasSuffix(f, " and isRead eq false") {
		t.Errorf("unread filter %q", f)
	}

	got, err = c.List(context.Background(), provider.ListQuery{Since: since, Max: 25, Query: "from:a.example", UnreadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	r = g.last()
	q = r.URL.Query()
	if r.URL.Path != "/me/mailFolders/inbox/messages" || q.Get("$search") != `"(from:a.example) AND received>=2026-12-12"` ||
		q.Has("$filter") || q.Has("$orderby") || r.Header.Get("ConsistencyLevel") != "eventual" {
		t.Errorf("query request %s", r.URL)
	}
	if len(got) != 1 || got[0].ID != "b" {
		t.Errorf("query result %+v", got)
	}

	got, _ = c.List(context.Background(), provider.ListQuery{Since: since, Max: 1})
	if len(got) != 1 || got[0].ID != "b" {
		t.Errorf("max 1: %+v", got)
	}
}

// BRD: FR-LIST-7
func TestQueryEscaping(t *testing.T) {
	s := Search(`a "b" \c`, now)
	if s != `"(a \"b\" \\c) AND received>=2026-12-19"` {
		t.Errorf("search %s", s)
	}
	// Unescaped quotes appear only at the two ends.
	inner := strings.ReplaceAll(strings.ReplaceAll(s[1:len(s)-1], `\\`, ""), `\"`, "")
	if strings.Contains(inner, `"`) {
		t.Errorf("value ends early: %s", s)
	}
	if Search("invoice OR receipt", now) != `"(invoice OR receipt) AND received>=2026-12-19"` {
		t.Error("not parenthesised")
	}
	_, c := newGraph(t)
	if _, err := c.List(context.Background(), provider.ListQuery{Since: now, Max: 5, Query: "a) OR (b"}); err == nil {
		t.Error("unbalanced query accepted")
	}
}

// BRD: FR-READ-4
func TestGetRequestsHTML(t *testing.T) {
	g, c := newGraph(t)
	m, err := c.Get(context.Background(), "AAk/x=")
	if err != nil {
		t.Fatal(err)
	}
	r := g.last()
	if r.Header.Get("Prefer") != `outlook.body-content-type="html"` || r.URL.EscapedPath() != "/me/messages/AAk%2Fx=" {
		t.Errorf("request %s %v", r.URL.EscapedPath(), r.Header)
	}
	if m.Body != "<p>hi</p>" || !m.BodyHTML || m.ID != "m" {
		t.Errorf("message %+v", m)
	}
}

// BRD: FR-READ-6
func TestGetRefusesOutsideInbox(t *testing.T) {
	g, c := newGraph(t)
	m, err := c.Get(context.Background(), "archived")
	if !errors.Is(err, provider.ErrNotInInbox) || m != nil || "Error: "+err.Error() != "Error: not in the inbox" {
		t.Errorf("archived: %+v %v", m, err)
	}
	// Refused before the body was ever requested.
	g.mu.Lock()
	for _, r := range g.reqs {
		if strings.Contains(r.URL.Query().Get("$select"), "body") || r.Header.Get("Prefer") != "" {
			t.Errorf("a refused message was fetched with %s", r.URL)
		}
	}
	g.mu.Unlock()
	if m, err := c.Get(context.Background(), "inbox-msg"); err != nil || m.Body == "" {
		t.Errorf("inbox: %+v %v", m, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) }))
	defer srv.Close()
	c = New(srv.Client(), staticTokens{}, nil)
	c.base = srv.URL
	if _, err := c.Get(context.Background(), "x"); err == nil || errors.Is(err, provider.ErrNotInInbox) {
		t.Errorf("no inbox id: %v", err)
	}
}

func TestErrorsPropagate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/me/mailFolders/inbox" && r.URL.Query().Get("fail") == "" {
			_, _ = io.WriteString(w, `{"id":"I"}`)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := New(srv.Client(), staticTokens{}, nil)
	c.base = srv.URL
	if _, err := c.List(context.Background(), provider.ListQuery{Since: now, Max: 5}); err == nil || err.Error() != "outlook unavailable (503)" {
		t.Errorf("list: %v", err)
	}
	if _, err := c.Get(context.Background(), "x"); err == nil {
		t.Error("get succeeded")
	}
	c.base = srv.URL + "/nowhere"
	if _, err := c.List(context.Background(), provider.ListQuery{Since: now, Max: 5}); err == nil {
		t.Error("inbox lookup failure ignored")
	}
}
