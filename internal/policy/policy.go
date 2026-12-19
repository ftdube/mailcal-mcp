// Package policy loads the withhold policy and decides which mail and events
// are withheld. The file is read once at startup and validated strictly: an
// unknown key, a bad pattern or an out-of-range limit stops the server.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/mail"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ftdube/mailcal-mcp/internal/sanitize"
)

// Unverified is the built-in category for mail whose From header does not
// parse to exactly one address.
const Unverified = "unverified"

// EmailKeepDomain and EmailDrop are the values of redaction.email_addresses.
const (
	EmailKeepDomain = "keep_domain"
	EmailDrop       = "drop"
)

// Policy is the validated withhold policy.
type Policy struct {
	Withhold  []Rule
	Calendar  Calendar
	Redaction Redaction
	Limits    Limits
}

// Rule withholds mail from its sender domains or with a matching subject.
type Rule struct {
	Category        string
	SenderDomains   []string
	SubjectPatterns []*regexp.Regexp
}

// Calendar names the calendars read and the event titles shown only as busy.
type Calendar struct {
	Calendars             []CalendarRef
	WithholdTitlePatterns []*regexp.Regexp
}

// CalendarRef maps a provider calendar ID to the name shown.
type CalendarRef struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
}

// Redaction holds the detector toggles the policy may set.
type Redaction struct {
	Phone           bool
	LongNumbers     bool
	StreetAddresses bool
	EmailAddresses  string
}

// Limits bounds body length, list size and date range.
type Limits struct {
	BodyChars int
	ListMax   int
	DaysMax   int
}

// The file's shape. Pointers tell an absent value from a zero one.
type rawPolicy struct {
	Withhold []struct {
		Category        string   `yaml:"category"`
		SenderDomains   []string `yaml:"sender_domains"`
		SubjectPatterns []string `yaml:"subject_patterns"`
	} `yaml:"withhold"`
	Calendar struct {
		Calendars             []CalendarRef `yaml:"calendars"`
		WithholdTitlePatterns []string      `yaml:"withhold_title_patterns"`
	} `yaml:"calendar"`
	Redaction struct {
		Phone           *bool   `yaml:"phone"`
		LongNumbers     *bool   `yaml:"long_numbers"`
		StreetAddresses *bool   `yaml:"street_addresses"`
		EmailAddresses  *string `yaml:"email_addresses"`
	} `yaml:"redaction"`
	Limits struct {
		BodyChars *int `yaml:"body_chars"`
		ListMax   *int `yaml:"list_max"`
		DaysMax   *int `yaml:"days_max"`
	} `yaml:"limits"`
}

// domainSyntax is DNS label syntax, internationalised labels included.
var domainSyntax = regexp.MustCompile(`^[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}\-]{0,61}[\p{L}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}\-]{0,61}[\p{L}\p{N}])?)*$`)

// Load reads and validates the policy at path. It is called once, at startup.
func Load(path string, log *slog.Logger) (*Policy, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the operator configures this path; no tool input reaches it
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return Parse(data, log)
}

// Parse validates a policy document.
func Parse(data []byte, log *slog.Logger) (*Policy, error) {
	var raw rawPolicy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	// One document only: a second would otherwise go unvalidated.
	var extra rawPolicy
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("more than one YAML document")
		}
		return nil, fmt.Errorf("policy: %w", err)
	}

	p := &Policy{
		Redaction: Redaction{Phone: true, LongNumbers: true, StreetAddresses: true, EmailAddresses: EmailKeepDomain},
		Limits:    Limits{BodyChars: 6000, ListMax: 50, DaysMax: 90},
	}
	var errs []error
	anyDomain := false
	for i, r := range raw.Withhold {
		where := fmt.Sprintf("withhold[%d]", i)
		cat := strings.TrimSpace(r.Category)
		switch cat {
		case "":
			errs = append(errs, fmt.Errorf("%s.category: required", where))
		case Unverified:
			errs = append(errs, fmt.Errorf("%s.category: %q is reserved", where, Unverified))
		}
		rule := Rule{Category: cat}
		for j, d := range r.SenderDomains {
			d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
			if !domainSyntax.MatchString(d) {
				errs = append(errs, fmt.Errorf("%s.sender_domains[%d]: not a domain (no wildcards: a domain already matches its subdomains)", where, j))
				continue
			}
			rule.SenderDomains = append(rule.SenderDomains, d)
			anyDomain = true
		}
		rule.SubjectPatterns, errs = compileAll(where+".subject_patterns", r.SubjectPatterns, errs)
		if len(rule.SenderDomains) == 0 && len(rule.SubjectPatterns) == 0 {
			errs = append(errs, fmt.Errorf("%s: needs sender_domains or subject_patterns", where))
		}
		p.Withhold = append(p.Withhold, rule)
	}
	for i, c := range raw.Calendar.Calendars {
		if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Name) == "" {
			errs = append(errs, fmt.Errorf("calendar.calendars[%d]: id and name are required", i))
		}
	}
	p.Calendar.Calendars = raw.Calendar.Calendars
	p.Calendar.WithholdTitlePatterns, errs = compileAll("calendar.withhold_title_patterns", raw.Calendar.WithholdTitlePatterns, errs)

	rd := raw.Redaction
	setBool(&p.Redaction.Phone, rd.Phone)
	setBool(&p.Redaction.LongNumbers, rd.LongNumbers)
	setBool(&p.Redaction.StreetAddresses, rd.StreetAddresses)
	if rd.EmailAddresses != nil {
		switch *rd.EmailAddresses {
		case EmailKeepDomain, EmailDrop:
			p.Redaction.EmailAddresses = *rd.EmailAddresses
		default:
			errs = append(errs, fmt.Errorf("redaction.email_addresses: %q is not %s or %s", *rd.EmailAddresses, EmailKeepDomain, EmailDrop))
		}
	}

	errs = setLimit(&p.Limits.BodyChars, raw.Limits.BodyChars, "limits.body_chars", 50000, errs)
	errs = setLimit(&p.Limits.ListMax, raw.Limits.ListMax, "limits.list_max", 200, errs)
	errs = setLimit(&p.Limits.DaysMax, raw.Limits.DaysMax, "limits.days_max", 365, errs)

	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if !anyDomain && log != nil {
		log.Warn("policy withholds by no sender domain; only subject patterns apply")
	}
	return p, nil
}

func compileAll(where string, patterns []string, errs []error) ([]*regexp.Regexp, []error) {
	var out []*regexp.Regexp
	for i, pat := range patterns {
		// Matched against normalised text, case-insensitively.
		re, err := regexp.Compile("(?i)" + sanitize.Normalize(pat))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s[%d]: not a valid RE2 pattern: %w", where, i, err))
			continue
		}
		out = append(out, re)
	}
	return out, errs
}

func setBool(dst *bool, v *bool) {
	if v != nil {
		*dst = *v
	}
}

func setLimit(dst *int, v *int, name string, upper int, errs []error) []error {
	if v == nil {
		return errs
	}
	if *v < 1 || *v > upper {
		return append(errs, fmt.Errorf("%s: %d is outside 1–%d", name, *v, upper))
	}
	*dst = *v
	return errs
}

// MatchMail decides whether a message is withheld, by the address in its From
// header (never the display name) and its subject. A From header that is not
// exactly one address is withheld as Unverified.
func (p *Policy) MatchMail(from, subject string) (category string, withheld bool) {
	addrs, err := mail.ParseAddressList(from)
	if err != nil || len(addrs) != 1 {
		return Unverified, true
	}
	domain := ""
	if at := strings.LastIndexByte(addrs[0].Address, '@'); at >= 0 {
		domain = strings.ToLower(strings.TrimRight(addrs[0].Address[at+1:], "."))
	}
	subj := sanitize.Normalize(subject)
	for _, r := range p.Withhold {
		if domainMatches(domain, r.SenderDomains) || anyMatch(r.SubjectPatterns, subj) {
			return r.Category, true
		}
	}
	return "", false
}

// MatchTitle decides whether a calendar event is shown only as busy.
func (p *Policy) MatchTitle(title string) bool {
	return anyMatch(p.Calendar.WithholdTitlePatterns, sanitize.Normalize(title))
}

// CalendarName returns the configured name of a calendar ID.
func (p *Policy) CalendarName(id string) (string, bool) {
	for _, c := range p.Calendar.Calendars {
		if c.ID == id {
			return c.Name, true
		}
	}
	return "", false
}

func domainMatches(domain string, suffixes []string) bool {
	if domain == "" {
		return false
	}
	for _, s := range suffixes {
		if domain == s || strings.HasSuffix(domain, "."+s) {
			return true
		}
	}
	return false
}

func anyMatch(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
