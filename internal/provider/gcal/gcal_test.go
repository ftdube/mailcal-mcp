package gcal

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type staticTokens struct{}

func (staticTokens) Token(context.Context) (string, error)           { return "t", nil }
func (staticTokens) Refresh(context.Context, string) (string, error) { return "t", nil }

const events = `{"items":[
 {"summary":"Standup","location":"Room","description":"d","start":{"dateTime":"2026-12-19T09:00:00-05:00"},"end":{"dateTime":"2026-12-19T09:15:00-05:00"},
  "organizer":{"email":"boss@Corp.Example"},"attendees":[{"email":"a@x.example"},{"email":"b@x.example"}],"conferenceData":{"entryPoints":[]},"id":"ev1","iCalUID":"u"},
 {"status":"cancelled","summary":"gone","start":{"dateTime":"2026-12-19T10:00:00Z"},"end":{"dateTime":"2026-12-19T11:00:00Z"}},
 {"summary":"Holiday","start":{"date":"2026-12-20"},"end":{"date":"2026-12-21"}},
 {"summary":"Third","start":{"dateTime":"2026-12-21T10:00:00Z"},"end":{"dateTime":"2026-12-21T11:00:00Z"}}
]}`

// BRD: FR-AGND-2
func TestEventsRequestAndParsing(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		if r.URL.Query().Get("fail") != "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, events)
	}))
	defer srv.Close()
	c := New(srv.Client(), staticTokens{}, nil)
	c.base = srv.URL
	loc, _ := time.LoadLocation("America/Toronto")
	from := time.Date(2026, 12, 19, 0, 0, 0, 0, loc)
	evs, err := c.Events(context.Background(), "team@group.calendar.google.com", from, from.AddDate(0, 0, 7), 2, loc)
	if err != nil {
		t.Fatal(err)
	}
	q := got.URL.Query()
	if got.URL.EscapedPath() != "/calendars/team@group.calendar.google.com/events" || q.Get("singleEvents") != "true" || q.Get("orderBy") != "startTime" ||
		q.Get("timeMin") != "2026-12-19T05:00:00Z" || q.Get("timeMax") != "2026-12-26T05:00:00Z" || q.Get("maxResults") != "2" {
		t.Errorf("request %s", got.URL)
	}
	if len(evs) != 2 {
		t.Fatalf("events %+v", evs)
	}
	e := evs[0]
	if e.Title != "Standup" || e.Location != "Room" || e.Description != "d" || e.Attendees != 2 || e.OrganizerDomain != "corp.example" || e.AllDay ||
		!e.Start.Equal(time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)) || e.Start.Location() != loc {
		t.Errorf("timed event %+v", e)
	}
	if h := evs[1]; !h.AllDay || h.Title != "Holiday" || !h.Start.Equal(time.Date(2026, 12, 20, 0, 0, 0, 0, loc)) || !h.End.Equal(time.Date(2026, 12, 21, 0, 0, 0, 0, loc)) {
		t.Errorf("all-day event %+v", h)
	}

	got = nil
	if evs, err := c.Events(context.Background(), "c", from, from, 0, loc); err != nil || evs != nil || got != nil {
		t.Errorf("limit 0: %v %v, requested %v", evs, err, got != nil)
	}

	c.base = srv.URL + "/x?fail=1&"
	if _, err := c.Events(context.Background(), "c", from, from, 5, loc); err == nil || err.Error() != "google-calendar unavailable (500)" {
		t.Errorf("failure: %v", err)
	}
	if !(when{Date: "junk"}).time(loc).Equal(time.Time{}.In(loc)) {
		t.Error("a junk date parsed")
	}
}
