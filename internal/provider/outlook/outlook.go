// Package outlook reads an Outlook.com mailbox over Microsoft Graph.
package outlook

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/provider"
	"github.com/ftdube/mailcal-mcp/internal/tokenstore"
)

// Name labels this provider in errors and metrics.
const Name = "outlook"

// Endpoints of Microsoft's consumer tenant and Graph.
const (
	TokenURL = "https://login.microsoftonline.com/consumers/oauth2/v2.0/token" // #nosec G101 -- an endpoint, not a credential
	GraphURL = "https://graph.microsoft.com/v1.0"
	Scope    = "offline_access Mail.Read"
)

// Grant returns the Outlook token grant: the consumers endpoint, a public
// client and read-only mail scopes.
func Grant(clientID, seed string) tokenstore.Grant {
	return tokenstore.Grant{Name: Name, TokenURL: TokenURL, ClientID: clientID, Scope: Scope, Seed: seed}
}

const fields = "id,receivedDateTime,from,subject,bodyPreview,isRead,parentFolderId"

// Client lists and reads the inbox.
type Client struct {
	api  *provider.API
	base string
}

// New returns a client over the shared HTTP client.
func New(client *http.Client, tokens provider.Tokens, rec provider.Recorder) *Client {
	return &Client{api: &provider.API{Name: Name, Client: client, Tokens: tokens, Recorder: rec}, base: GraphURL}
}

type graphMessage struct {
	ID               string    `json:"id"`
	ReceivedDateTime time.Time `json:"receivedDateTime"`
	From             struct {
		EmailAddress struct {
			Name    string `json:"name"`
			Address string `json:"address"`
		} `json:"emailAddress"`
	} `json:"from"`
	Subject        string `json:"subject"`
	BodyPreview    string `json:"bodyPreview"`
	IsRead         bool   `json:"isRead"`
	ParentFolderID string `json:"parentFolderId"`
	Body           struct {
		ContentType string `json:"contentType"`
		Content     string `json:"content"`
	} `json:"body"`
	Attachments []struct {
		ID string `json:"id"`
	} `json:"attachments"`
}

func (m *graphMessage) message() provider.Message {
	return provider.Message{
		ID:          m.ID,
		Received:    m.ReceivedDateTime,
		FromName:    m.From.EmailAddress.Name,
		FromAddress: m.From.EmailAddress.Address,
		Subject:     m.Subject,
		Snippet:     m.BodyPreview,
		Unread:      !m.IsRead,
		Attachments: len(m.Attachments),
	}
}

// List returns inbox messages received since q.Since, newest first.
// Without a query Graph filters and orders; with one, $search cannot be
// combined with either, so the date goes into the search and unread state
// and order are applied here. Anything outside the inbox or the window is
// dropped whatever Graph returned.
func (c *Client) List(ctx context.Context, q provider.ListQuery) ([]provider.Message, error) {
	if !provider.BalancedParens(q.Query) {
		return nil, errors.New("query has unbalanced parentheses")
	}
	inbox, err := c.inboxID(ctx)
	if err != nil {
		return nil, err
	}
	v := url.Values{}
	v.Set("$select", fields)
	v.Set("$expand", "attachments($select=id)")
	v.Set("$top", strconv.Itoa(q.Max))
	var header http.Header
	if q.Query == "" {
		filter := "receivedDateTime ge " + q.Since.UTC().Format(time.RFC3339)
		if q.UnreadOnly {
			filter += " and isRead eq false"
		}
		v.Set("$filter", filter)
		v.Set("$orderby", "receivedDateTime desc")
	} else {
		v.Set("$search", Search(q.Query, q.Since))
		header = http.Header{"ConsistencyLevel": {"eventual"}}
	}
	var page struct {
		Value []graphMessage `json:"value"`
	}
	if err := c.api.GetJSON(ctx, c.base+"/me/mailFolders/inbox/messages?"+v.Encode(), header, &page); err != nil {
		return nil, err
	}
	var out []provider.Message
	for i := range page.Value {
		m := &page.Value[i]
		if m.ParentFolderID != inbox || m.ReceivedDateTime.Before(q.Since) || (q.UnreadOnly && m.IsRead) {
			continue
		}
		out = append(out, m.message())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Received.After(out[j].Received) })
	if len(out) > q.Max {
		out = out[:q.Max]
	}
	return out, nil
}

// inboxID returns the inbox's folder id; Graph reports a message's folder
// only by id.
func (c *Client) inboxID(ctx context.Context) (string, error) {
	var inbox struct {
		ID string `json:"id"`
	}
	if err := c.api.GetJSON(ctx, c.base+"/me/mailFolders/inbox?$select=id", nil, &inbox); err != nil {
		return "", err
	}
	if inbox.ID == "" {
		return "", errors.New("outlook returned no inbox id")
	}
	return inbox.ID, nil
}

// Search builds Graph's quoted $search value: the query in parentheses,
// its quotes and backslashes escaped so it cannot close the value early,
// and the date clause.
func Search(query string, since time.Time) string {
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(query)
	return `"(` + esc + `) AND received>=` + since.UTC().Format("2006-01-02") + `"`
}

// Get reads one inbox message with its body, requested as HTML; a message
// in any other folder is refused.
func (c *Client) Get(ctx context.Context, id string) (*provider.Message, error) {
	inbox, err := c.inboxID(ctx)
	if err != nil {
		return nil, err
	}
	// The folder is checked before the body is requested, so nothing of a
	// message outside the inbox beyond its folder id is downloaded.
	msgURL := c.base + "/me/messages/" + url.PathEscape(id)
	var folder struct {
		ParentFolderID string `json:"parentFolderId"`
	}
	if err := c.api.GetJSON(ctx, msgURL+"?$select=parentFolderId", nil, &folder); err != nil {
		return nil, err
	}
	if folder.ParentFolderID != inbox {
		return nil, provider.ErrNotInInbox
	}
	v := url.Values{}
	v.Set("$select", fields+",body")
	v.Set("$expand", "attachments($select=id)")
	header := http.Header{"Prefer": {`outlook.body-content-type="html"`}}
	var m graphMessage
	if err := c.api.GetJSON(ctx, msgURL+"?"+v.Encode(), header, &m); err != nil {
		return nil, err
	}
	if m.ParentFolderID != inbox {
		return nil, provider.ErrNotInInbox
	}
	out := m.message()
	out.Body = m.Body.Content
	out.BodyHTML = strings.EqualFold(m.Body.ContentType, "html")
	return &out, nil
}
