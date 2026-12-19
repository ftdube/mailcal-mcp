package redact

import (
	"math/big"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/ftdube/mailcal-mcp/internal/sanitize"
)

// FR-RED-6: one-time codes and passwords.
var (
	codeKeyword     = regexp.MustCompile(`(?i)\b(?:codes?|passcode|one[- ]time|otp|pin|nip)\b`)
	codeToken       = regexp.MustCompile(`[\p{L}\p{N}]+`)
	passwordKeyword = regexp.MustCompile(`(?i)\b(?:temporary\s+password|password|passphrase|mot\s+de\s+passe(?:\s+temporaire)?)\b`)
	passwordFiller  = regexp.MustCompile(`(?i)^(?:[\s:=\-–—]+|(?:is|est|was|:)\b)+`)
	nonSpace        = regexp.MustCompile(`\S+`)
)

func findCodes(s string, _ Options) []match {
	var out []match
	for _, k := range codeKeyword.FindAllStringIndex(s, -1) {
		limit := k[1] + runeBytes(s[k[1]:], window)
		rest := s[k[1]:min(len(s), limit+64)]
		toks := codeToken.FindAllStringIndex(rest, -1)
		// A token with a digit or in capitals is preferred; only when the
		// window has none is an all-lowercase word taken, so "your code
		// below: X7K2" redacts X7K2, and "code: abcd" still redacts abcd.
		if m, ok := codeIn(rest, toks, k[1], limit, strongCodePart); ok {
			out = append(out, m)
		} else if m, ok := codeIn(rest, toks, k[1], limit, weakCodePart); ok {
			out = append(out, m)
		}
	}
	for _, k := range passwordKeyword.FindAllStringIndex(s, -1) {
		rest := s[k[1]:]
		skip := len(passwordFiller.FindString(rest))
		t := nonSpace.FindStringIndex(rest[skip:])
		if t == nil {
			continue
		}
		start, end := k[1]+skip+t[0], k[1]+skip+t[1]
		tok := strings.TrimRight(s[start:end], ".,;!?)")
		end = start + len(tok)
		if n := len([]rune(tok)); n >= 4 && n <= 64 {
			out = append(out, match{start, end, "[CODE]"})
		}
	}
	return sortMatches(out)
}

func codeIn(rest string, toks [][]int, base, limit int, part func(string) bool) (match, bool) {
	for i, t := range toks {
		if base+t[0] > limit {
			break
		}
		first := rest[t[0]:t[1]]
		// A code split once by a space or hyphen.
		if i+1 < len(toks) && toks[i+1][0] == t[1]+1 && (rest[t[1]] == ' ' || rest[t[1]] == '-') {
			second := rest[toks[i+1][0]:toks[i+1][1]]
			if part(first) && part(second) && codeLen(len(first)+len(second)) {
				return match{base + t[0], base + toks[i+1][1], "[CODE]"}, true
			}
		}
		if part(first) && codeLen(len(first)) {
			return match{base + t[0], base + t[1], "[CODE]"}, true
		}
	}
	return match{}, false
}

// Words that follow a code keyword without being the code.
var codeStopwords = map[string]bool{
	"below": true, "above": true, "here": true, "that": true, "this": true, "will": true, "expires": true,
	"valid": true, "your": true, "from": true, "with": true, "sent": true, "only": true, "when": true,
	"enter": true, "used": true, "follows": true, "code": true, "codes": true, "please": true, "into": true,
	"votre": true, "valide": true, "expire": true, "avec": true, "pour": true, "dans": true, "sera": true,
	"suivant": true, "voici": true, "entrez": true, "saisir": true, "envoyé": true, "est": true,
}

// A weak code part is ASCII letters in any case that is not a common word.
func weakCodePart(t string) bool {
	for _, r := range t {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return !codeStopwords[strings.ToLower(t)]
}

// A strong code part is ASCII letters and digits, with a digit or all upper
// case, so the words around a code ("is", "below") are not taken for it.
func strongCodePart(t string) bool {
	hasDigit, upper := false, true
	for _, r := range t {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
			upper = false
		default:
			return false
		}
	}
	return hasDigit || upper
}

func codeLen(n int) bool { return n >= 4 && n <= 8 }

// FR-RED-21: email addresses.
// Internationalised local parts and domains included.
var email = regexp.MustCompile(`[\p{L}\p{M}\p{N}._%+\-]+@([\p{L}\p{N}](?:[\p{L}\p{M}\p{N}\-]*[\p{L}\p{N}])?(?:\.[\p{L}\p{N}](?:[\p{L}\p{M}\p{N}\-]*[\p{L}\p{N}])?)*\.\p{L}{2,})`)

func findEmails(s string, o Options) []match {
	var out []match
	for _, m := range email.FindAllStringSubmatchIndex(s, -1) {
		if m[0] > 0 && strings.ContainsRune("._%+-", rune(s[m[0]-1])) {
			continue
		}
		if !bounded(s, m[0], m[1], false) {
			continue
		}
		domain := strings.ToLower(s[m[2]:m[3]])
		repl := "[EMAIL@" + domain + "]"
		if o.DropEmailDomain || sanitize.DigitGroup(domain) > maxPlaceholderDigits {
			repl = "[EMAIL]"
		}
		out = append(out, match{m[0], m[1], repl})
	}
	return out
}

// FR-RED-7: API keys and other long random tokens.
var token = regexp.MustCompile(`[A-Za-z0-9_\-]{32,}`)

func findTokens(s string, _ Options) []match {
	return simple(s, token, false, func(t string) bool {
		return strings.ContainsFunc(t, unicode.IsLetter) && strings.ContainsFunc(t, unicode.IsDigit)
	}, "[TOKEN]")
}

// FR-RED-8: IBANs, by the mod-97 check. A spaced candidate may run into a
// following word, so shorter prefixes are tried.
var iban = regexp.MustCompile(`(?i)[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}`)

func findIBANs(s string, _ Options) []match {
	var out []match
	for _, m := range iban.FindAllStringIndex(s, -1) {
		var ends []int
		var compact []byte
		for i := m[0]; i < m[1]; i++ {
			if s[i] != ' ' {
				compact = append(compact, s[i])
				ends = append(ends, i+1)
			}
		}
		for n := len(compact); n >= 15; n-- {
			if bounded(s, m[0], ends[n-1], false) && mod97(strings.ToUpper(string(compact[:n]))) {
				out = append(out, match{m[0], ends[n-1], "[IBAN]"})
				break
			}
		}
	}
	return out
}

func mod97(iban string) bool {
	r := iban[4:] + iban[:4]
	var b strings.Builder
	for _, c := range r {
		switch {
		case c >= '0' && c <= '9':
			b.WriteRune(c)
		case c >= 'A' && c <= 'Z':
			b.WriteString(big.NewInt(int64(c - 'A' + 10)).String())
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(b.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

// FR-RED-9: card numbers, by Luhn. Contiguous runs first, so a maximal run
// is always judged whole; then grouped forms, trying shorter prefixes.
var (
	cardRun     = regexp.MustCompile(`\d{13,19}`)
	cardGrouped = regexp.MustCompile(`\d(?:[ \-]?\d){12,18}`)
)

func findCards(s string, _ Options) []match {
	out := simple(s, cardRun, true, func(t string) bool { return luhn(t) }, "[CARD]")
	for _, m := range cardGrouped.FindAllStringIndex(s, -1) {
		if !strings.ContainsAny(s[m[0]:m[1]], " -") {
			continue
		}
		var ends []int
		var digits []byte
		for i := m[0]; i < m[1]; i++ {
			if s[i] >= '0' && s[i] <= '9' {
				digits = append(digits, s[i])
				ends = append(ends, i+1)
			}
		}
		for n := len(digits); n >= 13; n-- {
			if bounded(s, m[0], ends[n-1], true) && luhn(string(digits[:n])) {
				out = append(out, match{m[0], ends[n-1], "[CARD]"})
				break
			}
		}
	}
	return sortMatches(out)
}

// FR-RED-22: US social security numbers, after a keyword.
var (
	ssnKeyword = regexp.MustCompile(`(?i)\b(?:ssn|social\s+security)\b`)
	ssnValue   = regexp.MustCompile(`\d{3}-\d{2}-\d{4}|\d{9}`)
)

func findSSNs(s string, _ Options) []match {
	return gated(s, ssnKeyword, ssnValue, true, nil, "[SSN]")
}

// FR-RED-10: Canadian social insurance numbers, by Luhn.
var sin = regexp.MustCompile(`\d{9}|\d{3} \d{3} \d{3}|\d{3}-\d{3}-\d{3}`)

func findSINs(s string, _ Options) []match {
	return simple(s, sin, true, func(t string) bool {
		d := digitsOf(t)
		return d[0] != '0' && d[0] != '8' && luhn(d)
	}, "[SIN]")
}

// FR-RED-11: Quebec health insurance numbers.
var healthQC = regexp.MustCompile(`(?i)[A-Z]{4} ?\d{4} ?\d{4}`)

func findHealthCardsQC(s string, _ Options) []match {
	return simple(s, healthQC, false, nil, "[HEALTH-CARD]")
}

// FR-RED-12: Ontario health card numbers, after a keyword.
var (
	healthONKeyword = regexp.MustCompile(`(?i)\b(?:ohip|health\s+card|carte\s+santé|carte\s+d'assurance[\s-]maladie)`)
	healthONValue   = regexp.MustCompile(`\d{4}[ \-]?\d{3}[ \-]?\d{3}(?:[ \-]?[A-Za-z]{2})?`)
)

func findHealthCardsON(s string, _ Options) []match {
	return gated(s, healthONKeyword, healthONValue, false, nil, "[HEALTH-CARD]")
}

// FR-RED-13: Quebec and Ontario driver's licences.
// Separate patterns: with one alternation, the shorter form would win at a
// position and the longer one never be tried there.
var (
	licenceQC = regexp.MustCompile(`(?i)[A-Z]\d{4}-?\d{6}-?\d{2}`)
	licenceON = regexp.MustCompile(`(?i)[A-Z]\d{4}-?\d{5}-?\d{5}`)
)

func findLicences(s string, _ Options) []match {
	out := simple(s, licenceQC, false, nil, "[LICENCE]")
	return sortMatches(append(out, simple(s, licenceON, false, nil, "[LICENCE]")...))
}

// FR-RED-14: passport numbers, after a keyword.
var (
	passportKeyword = regexp.MustCompile(`(?i)\b(?:passport|passeport)\b`)
	passportValue   = regexp.MustCompile(`(?i)[A-Z]{2}\d{6}`)
)

func findPassports(s string, _ Options) []match {
	return gated(s, passportKeyword, passportValue, false, nil, "[PASSPORT]")
}

// FR-RED-15: dates of birth, after a keyword.
var (
	dobKeyword = regexp.MustCompile(`(?i)\b(?:date\s+of\s+birth|birth\s*date|dob|born|date\s+de\s+naissance|née?\s+le)\b`)
	dobValue   = regexp.MustCompile(`(?i)\d{4}[\-/.]\d{1,2}[\-/.]\d{1,2}` +
		`|\d{1,2}[\-/.]\d{1,2}[\-/.]\d{2,4}` +
		`|\d{1,2}(?:er)?\s+(?:janvier|février|fevrier|mars|avril|mai|juin|juillet|août|aout|septembre|octobre|novembre|décembre|decembre)\s+\d{4}` +
		`|(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}` +
		`|\d{1,2}\s+(?:january|february|march|april|may|june|july|august|september|october|november|december)\s+\d{4}`)
)

func findDOBs(s string, _ Options) []match {
	return gated(s, dobKeyword, dobValue, false, nil, "[DOB]")
}

// FR-RED-16: bank transit numbers, and identifiers after an account keyword.
var (
	transit        = regexp.MustCompile(`\d{5}-\d{3}`)
	accountKeyword = regexp.MustCompile(`(?i)\b(?:account|acct|folio|policy|member|client|contract|compte|police|membre|contrat)\b`)
	accountValue   = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9\-]{3,}`)
)

func findAccounts(s string, _ Options) []match {
	out := simple(s, transit, true, nil, "[ACCOUNT]")
	out = append(out, gated(s, accountKeyword, accountValue, false, func(t string) bool {
		return len(digitsOf(t)) >= 3
	}, "[ACCOUNT]")...)
	return sortMatches(out)
}

// FR-RED-17: Canadian postal codes (no D, F, I, O, Q or U; no W or Z first).
var postal = regexp.MustCompile(`(?i)[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z] ?\d[ABCEGHJ-NPRSTV-Z]\d`)

func findPostalCodes(s string, _ Options) []match {
	return simple(s, postal, false, nil, "[POSTAL]")
}

// FR-RED-18: civic addresses: an English street type after the name, or a
// French one before it.
var (
	// Street types that are rarely ordinary words match in any case; the
	// others (Drive, Way, Place ...) only capitalised, after capitalised names.
	addressEN = regexp.MustCompile(`\d{1,6}(?:-\d{1,4})?\s+(?:[\p{L}\p{N}][\p{L}\p{M}\p{N}'.\-]*\s+){1,3}` +
		`(?i:street|st|avenue|ave|road|rd|boulevard|blvd|crescent|cres|terrace|parkway|pkwy|highway|hwy)\b\.?` + addressUnitEN)
	addressENStrict = regexp.MustCompile(`\d{1,6}(?:-\d{1,4})?\s+(?:[\p{Lu}\p{N}][\p{L}\p{M}\p{N}'.\-]*\s+){1,3}` +
		`(?:Drive|Dr|Lane|Ln|Court|Ct|Way|Place|Pl)\b\.?` + addressUnitEN)
	addressUnitEN = `(?:,?\s+(?i:apt|apartment|suite|unit|#)\.?\s*[\w\-]+)?`
	addressFR     = regexp.MustCompile(`\d{1,6}(?:-\d{1,4})?,?\s+` +
		`(?i:rue|avenue|av\.|boulevard|boul\.|chemin|ch\.|place|rang|route|côte|cote|montée|montee|impasse|allée|allee|croissant|terrasse|promenade)\s+` +
		// The first name word in any case; later ones only capitalised, so
		// trailing ordinary words are not taken.
		`(?:(?i:de|du|des|la|le|l'|d'|saint|sainte|st|ste)[\s\-]*)*[\p{L}][\p{L}\p{M}'\-]*(?:[\s\-](?:(?i:de|du|des|la|le)\s+)?\p{Lu}[\p{L}\p{M}'\-]*){0,3}` +
		`(?:,?\s+(?i:app\.?|appartement|bureau|suite|#)\s*[\w\-]+)?`)
)

func findAddresses(s string, _ Options) []match {
	out := simple(s, addressEN, false, notPhrase, "[ADDRESS]")
	out = append(out, simple(s, addressENStrict, false, nil, "[ADDRESS]")...)
	out = append(out, simple(s, addressFR, false, nil, "[ADDRESS]")...)
	return sortMatches(out)
}

// FR-RED-19: North American phone numbers, with an optional extension.
var phone = regexp.MustCompile(`(?:\+?1[ .\-]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[ .\-]?[2-9]\d{2}[ .\-]?\d{4}(?:\s*(?i:ext\.?|x|poste|p\.)\s*\d{1,6})?`)

func findPhones(s string, _ Options) []match {
	return simple(s, phone, true, nil, "[PHONE]")
}

// FR-RED-20: any remaining run of ten or more digits.
var longNumber = regexp.MustCompile(`\d{10,}`)

func findLongNumbers(s string, _ Options) []match {
	return simple(s, longNumber, true, nil, "[NUMBER]")
}

func sortMatches(ms []match) []match {
	slices.SortStableFunc(ms, func(a, b match) int {
		if a.start != b.start {
			return a.start - b.start
		}
		return b.end - a.end
	})
	return ms
}

// Words that make "2 kids crossed the street" a phrase, not an address.
var addressStopwords = map[string]bool{
	"the": true, "a": true, "an": true, "on": true, "in": true, "at": true, "to": true, "of": true, "and": true,
	"or": true, "my": true, "our": true, "your": true, "this": true, "that": true, "across": true, "down": true,
	"up": true, "along": true, "from": true, "into": true, "crossed": true, "same": true, "other": true,
}

func notPhrase(m string) bool {
	for _, w := range strings.Fields(m) {
		if addressStopwords[strings.ToLower(w)] {
			return false
		}
	}
	return true
}
