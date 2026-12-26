package provider

import (
	"errors"
	"strings"
	"time"
)

// ErrNotInInbox refuses a read of a message outside the inbox.
var ErrNotInInbox = errors.New("not in the inbox")

// Message is one mail message as a provider returns it, before policy,
// sanitization or redaction. Recipients and other headers are not kept.
type Message struct {
	ID          string // the provider's own id, without prefix
	Received    time.Time
	FromName    string
	FromAddress string
	Subject     string
	Unread      bool
	Attachments int
	Body        string // filled by a single-message read only
	BodyHTML    bool
}

// ListQuery selects the messages a listing returns.
type ListQuery struct {
	Since      time.Time // the start of the window
	Days       int       // the window in whole days, for providers that take it so
	Query      string    // provider search syntax; empty for none
	UnreadOnly bool
	Max        int // the most messages to scan

	// A provider that fetches messages one by one may stop scanning once
	// Want of them are not Withheld. Zero scans up to Max.
	Want     int
	Withheld func(Message) bool // nil when none is
}

// Event is one calendar event instance.
type Event struct {
	Start, End      time.Time
	AllDay          bool
	Title           string
	Location        string
	Description     string
	Attendees       int
	OrganizerDomain string
}

// Domain returns the part of an address after its last @, lowercased.
func Domain(address string) string {
	i := strings.LastIndexByte(address, '@')
	if i < 0 {
		return ""
	}
	return strings.ToLower(address[i+1:])
}

// BalancedParens reports whether every parenthesis in q closes, in order.
func BalancedParens(q string) bool {
	depth := 0
	for _, r := range q {
		switch r {
		case '(':
			depth++
		case ')':
			if depth--; depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}
