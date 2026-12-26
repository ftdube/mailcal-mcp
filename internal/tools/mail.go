package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ftdube/mailcal-mcp/internal/provider"
)

// Argument limits of BRD §11.2.
const (
	MaxQuery = 200
	MaxID    = 512
)

// refusal is an error whose text is fixed by the BRD, punctuation included.
type refusal string

func (r refusal) Error() string { return string(r) }

const errWithheld refusal = "withheld by policy."

// The id alphabet of each provider (FR-READ-1): Gmail ids are hexadecimal,
// Graph ids base64, standard or URL-safe; the providers path-escape them.
var idAlphabet = map[string]*regexp.Regexp{
	Outlook: regexp.MustCompile(`^[A-Za-z0-9+/_=-]+$`),
	Gmail:   regexp.MustCompile(`^[A-Za-z0-9]+$`),
}

// domainSyntax is what a header may show of a sender or organizer domain.
var domainSyntax = regexp.MustCompile(`^[\p{L}\p{N}.-]{1,253}$`)

const timeLayout = "2006-01-02 15:04 MST"

// accounts resolves the account argument to configured accounts, in a fixed
// order.
func (s *Server) accounts(name string) ([]string, error) {
	if name == "all" {
		var out []string
		for _, a := range []string{Outlook, Gmail} {
			if s.Mail[a] != nil {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("no mail account configured")
		}
		return out, nil
	}
	if s.Mail[name] == nil {
		return nil, fmt.Errorf("unknown account; use all or a configured one")
	}
	return []string{name}, nil
}

type listed struct {
	account string
	msg     provider.Message
}

func (s *Server) listMail(ctx context.Context, raw json.RawMessage, c *Call) (string, error) {
	var a struct {
		Account    *string  `json:"account"`
		Days       *float64 `json:"days"`
		Query      *string  `json:"query"`
		UnreadOnly *bool    `json:"unread_only"`
		Limit      *float64 `json:"limit"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	lim := s.Policy.Limits
	days := clamp(a.Days, 7, 1, lim.DaysMax)
	limit := clamp(a.Limit, 25, 1, lim.ListMax)
	account := "all"
	if a.Account != nil {
		account = *a.Account
	}
	query := ""
	if a.Query != nil {
		query = *a.Query
	}
	// Measured as sent, before trimming.
	c.QueryLength = utf8.RuneCountInString(query)
	query = strings.TrimSpace(query)
	if c.QueryLength > MaxQuery {
		return "", fmt.Errorf("query over %d characters", MaxQuery)
	}
	if !provider.BalancedParens(query) {
		return "", fmt.Errorf("query has unbalanced parentheses")
	}
	accounts, err := s.accounts(account)
	if err != nil {
		return "", err
	}
	c.Account = account

	now := s.Now()
	q := provider.ListQuery{
		Since:      now.Add(-time.Duration(days) * 24 * time.Hour),
		Days:       days,
		Query:      query,
		UnreadOnly: a.UnreadOnly != nil && *a.UnreadOnly,
		Max:        lim.ListMax,
		Want:       limit,
		Withheld: func(m provider.Message) bool {
			_, ok := s.Policy.MatchMail(m.FromAddress, m.Subject)
			return ok
		},
	}
	msgs := make([][]provider.Message, len(accounts))
	errs := make([]error, len(accounts))
	var wg sync.WaitGroup
	for i, acct := range accounts {
		wg.Go(func() {
			errs[i] = s.safely(c.Tool, func() (err error) {
				msgs[i], err = s.Mail[acct].List(ctx, q)
				return err
			})
		})
	}
	wg.Wait()

	var b strings.Builder
	var readable []listed
	for i, acct := range accounts {
		if errs[i] != nil {
			b.WriteString(accountError(acct, errs[i]) + "\n")
			continue
		}
		withheld := map[string]int{}
		for _, m := range msgs[i] {
			if cat, ok := s.Policy.MatchMail(m.FromAddress, m.Subject); ok {
				c.withhold(cat, true)
				withheld[cat]++
				continue
			}
			readable = append(readable, listed{acct, m})
		}
		// With a query, even the counts would answer it (FR-LIST-11).
		if query == "" && len(withheld) > 0 {
			b.WriteString(withheldLine(acct, withheld) + "\n")
		}
	}
	slices.SortStableFunc(readable, func(x, y listed) int { return y.msg.Received.Compare(x.msg.Received) })
	if len(readable) > limit {
		readable = readable[:limit]
	}
	blocks := []string{b.String()}
	if len(readable) == 0 {
		blocks = append(blocks, "No messages.\n")
	}
	for _, l := range readable {
		it := s.messageItem(c, l.account, &l.msg)
		blocks = append(blocks, it.String())
	}
	c.Returned = len(readable)
	return join(blocks), nil
}

func (s *Server) readMail(ctx context.Context, raw json.RawMessage, c *Call) (string, error) {
	var a struct {
		ID *string `json:"id"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	if a.ID == nil {
		return "", fmt.Errorf("id is required")
	}
	account, id, err := s.parseID(*a.ID)
	if err != nil {
		return "", err
	}
	c.Account = account

	var m *provider.Message
	err = s.safely(c.Tool, func() (err error) {
		m, err = s.Mail[account].Get(ctx, id)
		return err
	})
	if err != nil {
		return "", err
	}
	// Re-evaluated on what was fetched: the id may never have been listed.
	if cat, ok := s.Policy.MatchMail(m.FromAddress, m.Subject); ok {
		c.withhold(cat, true)
		return "", errWithheld
	}
	it := s.messageItem(c, account, m)
	it.long("Body", m.Body, m.BodyHTML, s.Policy.Limits.BodyChars)
	c.Returned = 1
	return it.String(), nil
}

// parseID routes a prefixed id to its account (FR-READ-1).
func (s *Server) parseID(full string) (account, id string, err error) {
	if len(full) > MaxID {
		return "", "", fmt.Errorf("id over %d characters", MaxID)
	}
	account, id, ok := strings.Cut(full, ":")
	re := idAlphabet[account]
	if !ok || re == nil {
		return "", "", fmt.Errorf("unknown id prefix; use outlook:<id> or gmail:<id>")
	}
	if !re.MatchString(id) {
		return "", "", fmt.Errorf("malformed %s id", account)
	}
	if s.Mail[account] == nil {
		return "", "", fmt.Errorf("%s is not configured", account)
	}
	return account, id, nil
}

// messageItem starts a message's item with the FR-LIST-2 fields, the body
// left to the caller.
func (s *Server) messageItem(c *Call, account string, m *provider.Message) *item {
	id := "(unavailable)"
	if idAlphabet[account].MatchString(m.ID) && len(m.ID)+len(account)+1 <= MaxID {
		id = account + ":" + m.ID
	}
	unread := "no"
	if m.Unread {
		unread = "yes"
	}
	header := strings.Join([]string{
		"id: " + id,
		"received: " + m.Received.In(s.Location).Format(timeLayout),
		"sender domain: " + domain(provider.Domain(m.FromAddress)),
		"unread: " + unread,
		"attachments: " + strconv.Itoa(m.Attachments),
	}, " · ")
	it := s.item(c, header)
	it.short("From", m.FromName)
	it.short("Subject", m.Subject)
	return it
}

func domain(d string) string {
	if !domainSyntax.MatchString(d) {
		return "(none)"
	}
	return d
}

func withheldLine(account string, counts map[string]int) string {
	cats := slices.Sorted(maps.Keys(counts))
	parts := make([]string, len(cats))
	for i, cat := range cats {
		parts[i] = strconv.Itoa(counts[cat]) + " " + cat
	}
	return "Withheld by policy in " + account + ": " + strings.Join(parts, ", ")
}

// join separates non-empty blocks by a blank line.
func join(blocks []string) string {
	return strings.Join(slices.DeleteFunc(blocks, func(b string) bool { return b == "" }), "\n")
}

// accountError names the failed account (FR-LIST-10); provider errors already
// lead with their provider's name.
func accountError(name string, err error) string {
	msg := err.Error()
	if !strings.HasPrefix(msg, name+" ") {
		msg = name + ": " + msg
	}
	return "Error: " + msg
}
