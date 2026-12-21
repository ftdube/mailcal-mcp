package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/provider"
)

// Calendar account and limits.
const (
	CalendarAccount = "google-calendar"
	MaxDescription  = 500
	// eventScan is how many events each calendar is asked for, so the
	// [more: n] line can name how many the list_max cap cut.
	eventScan = 250
)

type scheduled struct {
	calendar string
	order    int
	ev       provider.Event
}

func (s *Server) agenda(ctx context.Context, raw json.RawMessage, c *Call) (string, error) {
	var a struct {
		DaysAhead *float64 `json:"days_ahead"`
		DaysBack  *float64 `json:"days_back"`
	}
	if err := decode(raw, &a); err != nil {
		return "", err
	}
	c.Account = CalendarAccount
	if s.Calendar == nil {
		return "", fmt.Errorf("%s is not configured", CalendarAccount)
	}
	lim := s.Policy.Limits
	ahead := clamp(a.DaysAhead, 7, 0, lim.DaysMax)
	back := clamp(a.DaysBack, 0, 0, lim.DaysMax)
	y, m, d := s.Now().In(s.Location).Date()
	from := time.Date(y, m, d-back, 0, 0, 0, 0, s.Location)
	to := time.Date(y, m, d+ahead+1, 0, 0, 0, 0, s.Location)

	cals := s.Policy.Calendar.Calendars
	events := make([][]provider.Event, len(cals))
	errs := make([]error, len(cals))
	var wg sync.WaitGroup
	for i, cal := range cals {
		wg.Go(func() {
			errs[i] = s.safely(c.Tool, func() (err error) {
				events[i], err = s.Calendar.Events(ctx, cal.ID, from, to, eventScan, s.Location)
				return err
			})
		})
	}
	wg.Wait()

	var b strings.Builder
	var all []scheduled
	full := false
	for i, cal := range cals {
		if errs[i] != nil {
			// Named by its configured name, never its id (FR-AGND-6).
			b.WriteString("Error: calendar " + cal.Name + " failed: " + errs[i].Error() + "\n")
			continue
		}
		full = full || len(events[i]) >= eventScan
		for _, ev := range events[i] {
			all = append(all, scheduled{cal.Name, i, ev})
		}
	}
	slices.SortStableFunc(all, func(x, y scheduled) int {
		if n := x.ev.Start.Compare(y.ev.Start); n != 0 {
			return n
		}
		return x.order - y.order
	})
	more := 0
	if len(all) > lim.ListMax {
		more = len(all) - lim.ListMax
		all = all[:lim.ListMax]
	}
	blocks := []string{b.String()}
	if len(all) == 0 {
		blocks = append(blocks, "No events.\n")
	}
	for _, e := range all {
		blocks = append(blocks, s.event(c, e))
	}
	if more > 0 {
		at := ""
		if full {
			at = "at least "
		}
		blocks = append(blocks, "[more: "+at+strconv.Itoa(more)+" events not shown]\n")
	}
	c.Returned = len(all)
	return join(blocks), nil
}

func (s *Server) event(c *Call, e scheduled) string {
	ev := e.ev
	start, end := ev.Start.In(s.Location).Format(timeLayout), ev.End.In(s.Location).Format(timeLayout)
	if ev.AllDay {
		// Google's all-day end date is exclusive.
		start, end = ev.Start.Format(time.DateOnly), ev.End.AddDate(0, 0, -1).Format(time.DateOnly)
	}
	when := "start: " + start + " · end: " + end + " · calendar: " + e.calendar
	if s.Policy.MatchTitle(ev.Title) {
		c.withhold("", false)
		return when + " · [busy: withheld]\n"
	}
	parts := []string{when}
	if ev.AllDay {
		parts = append(parts, "all day")
	}
	parts = append(parts,
		"attendees: "+strconv.Itoa(ev.Attendees),
		"organizer domain: "+domain(ev.OrganizerDomain))
	it := s.item(c, strings.Join(parts, " · "))
	it.short("Title", ev.Title)
	it.short("Location", ev.Location)
	it.long("Description", ev.Description, strings.Contains(ev.Description, "<"), MaxDescription)
	return it.String()
}
