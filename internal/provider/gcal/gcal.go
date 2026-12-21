// Package gcal reads Google Calendar events over its REST API.
package gcal

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/provider"
)

// Name labels this provider in errors and metrics.
const Name = "google-calendar"

// APIURL is Calendar's REST root.
const APIURL = "https://www.googleapis.com/calendar/v3"

// Client reads events. It uses the Google token of package gmail.
type Client struct {
	api  *provider.API
	base string
}

// New returns a client over the shared HTTP client.
func New(client *http.Client, tokens provider.Tokens, rec provider.Recorder) *Client {
	return &Client{api: &provider.API{Name: Name, Client: client, Tokens: tokens, Recorder: rec}, base: APIURL}
}

type when struct {
	Date     string    `json:"date"`
	DateTime time.Time `json:"dateTime"`
}

type gcalEvent struct {
	Status      string `json:"status"`
	Summary     string `json:"summary"`
	Location    string `json:"location"`
	Description string `json:"description"`
	Start       when   `json:"start"`
	End         when   `json:"end"`
	Organizer   struct {
		Email string `json:"email"`
	} `json:"organizer"`
	Attendees []struct {
		Email string `json:"email"`
	} `json:"attendees"`
}

func (w when) time(loc *time.Location) time.Time {
	if w.Date != "" {
		if t, err := time.ParseInLocation("2006-01-02", w.Date, loc); err == nil {
			return t
		}
	}
	return w.DateTime.In(loc)
}

// Events returns the single instances of one calendar's events overlapping
// [from, to), ordered by start, at most limit of them; all-day dates are
// read in loc.
func (c *Client) Events(ctx context.Context, calendarID string, from, to time.Time, limit int, loc *time.Location) ([]provider.Event, error) {
	if limit <= 0 {
		return nil, nil
	}
	v := url.Values{
		"singleEvents": {"true"},
		"orderBy":      {"startTime"},
		"timeMin":      {from.UTC().Format(time.RFC3339)},
		"timeMax":      {to.UTC().Format(time.RFC3339)},
		"maxResults":   {strconv.Itoa(limit)},
	}
	var page struct {
		Items []gcalEvent `json:"items"`
	}
	u := c.base + "/calendars/" + url.PathEscape(calendarID) + "/events?" + v.Encode()
	if err := c.api.GetJSON(ctx, u, nil, &page); err != nil {
		return nil, err
	}
	var out []provider.Event
	for _, e := range page.Items {
		if e.Status == "cancelled" {
			continue
		}
		out = append(out, provider.Event{
			Start:           e.Start.time(loc),
			End:             e.End.time(loc),
			AllDay:          e.Start.Date != "",
			Title:           e.Summary,
			Location:        e.Location,
			Description:     e.Description,
			Attendees:       len(e.Attendees),
			OrganizerDomain: provider.Domain(e.Organizer.Email),
		})
		if len(out) == limit {
			break
		}
	}
	return out, nil
}
