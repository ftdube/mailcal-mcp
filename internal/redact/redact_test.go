package redact

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var update = flag.Bool("update", false, "rewrite golden files")

type tc struct {
	in, want string
}

func run(t *testing.T, o Options, cases []tc) {
	t.Helper()
	for _, c := range cases {
		if got, _ := Redact(c.in, o); got != c.want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

// BRD: FR-RED-1
func TestDetectorOrder(t *testing.T) {
	run(t, Defaults(), []tc{
		{"card 4532015112830366", "card [CARD]"},
		{"jean.tremblay5145550199@gmail.example", "[EMAIL@gmail.example]"},
		{"SSN: 130692544", "SSN: [SSN]"},
		{"SIN 130 692 544", "SIN [SIN]"},
	})
}

// BRD: FR-RED-2
func TestAdjacentMatches(t *testing.T) {
	run(t, Defaults(), []tc{
		{"4111111111111111,4532015112830366;a@b.example (514) 555-0199", "[CARD],[CARD];[EMAIL@b.example] [PHONE]"},
		{"H2X 1Y4 H3B 2Y5", "[POSTAL] [POSTAL]"},
	})
}

// BRD: FR-RED-3
func TestPlaceholdersAreNotRedactedAgain(t *testing.T) {
	keep := "[link: a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.example]"
	if got, _ := Redact(keep, Defaults()); got != keep {
		t.Errorf("got %q", got)
	}
	for _, in := range corpus(t) {
		once, _ := Redact(in, Defaults())
		if twice, _ := Redact(once, Defaults()); twice != once {
			t.Errorf("not idempotent:\n once %q\ntwice %q", once, twice)
		}
	}
}

// BRD: FR-RED-4
func TestCounts(t *testing.T) {
	in := "Card 4111111111111111 and 4532015112830366, mail a@b.example, call 514-555-0199, ref 123456789012."
	_, got := Redact(in, Defaults())
	want := Counts{"CARD": 2, "EMAIL": 1, "PHONE": 1, "NUMBER": 1}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %d, want %d", k, got[k], v)
		}
	}
}

// BRD: FR-RED-5
func TestBoundaries(t *testing.T) {
	run(t, Defaults(), []tc{
		{"14532015112830366", "[NUMBER]"},
		{"x4532015112830366y", "x[CARD]y"},
		{" 4532015112830366 ", " [CARD] "},
		{"é4532015112830366", "é[CARD]"},
		{"4532015112830366é", "[CARD]é"},
		{"4532015112830366۵", "[CARD]۵"},
		{"٣0000000000000000", "٣[CARD]"},
	})
}

// BRD: FR-RED-6
func TestCodes(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Your verification code is 482-913", "Your verification code is [CODE]"},
		{"Votre code : 4829", "Votre code : [CODE]"},
		{"Temporary password: Xk9!pQ2#vL7m", "Temporary password: [CODE]"},
		{"Room 4829", "Room 4829"},
		{"Votre code de vérification est 7Q2 K9P.", "Votre code de vérification est [CODE]."},
		{"Your one-time passcode: AB12CD", "Your one-time passcode: [CODE]"},
		{"Votre NIP temporaire : 5521", "Votre NIP temporaire : [CODE]"},
		{"Votre mot de passe est hunter22.", "Votre mot de passe est [CODE]."},
		{"code is 12", "code is 12"},
	})
}

// BRD: FR-RED-7
func TestTokens(t *testing.T) {
	shape := strings.Repeat("a1B2_", 8)
	run(t, Defaults(), []tc{
		{"key " + shape, "key [TOKEN]"},
		{"word " + strings.Repeat("abcd", 10), "word " + strings.Repeat("abcd", 10)},
	})
}

// BRD: FR-RED-8
func TestIBANs(t *testing.T) {
	run(t, Defaults(), []tc{
		{"IBAN GB82WEST12345698765432.", "IBAN [IBAN]."},
		{"IBAN GB82 WEST 1234 5698 7654 32 Thanks", "IBAN [IBAN] Thanks"},
		{"IBAN DE89 3704 0044 0532 0130 00", "IBAN [IBAN]"},
	})
	if got, _ := Redact("IBAN GB82 WEST 1234 5698 7654 33", Defaults()); strings.Contains(got, "[IBAN]") {
		t.Errorf("wrong check digit redacted: %q", got)
	}
}

// BRD: FR-RED-9
func TestCards(t *testing.T) {
	run(t, Defaults(), []tc{
		{"4111111111111111", "[CARD]"},
		{"4111 1111 1111 1111", "[CARD]"},
		{"4111-1111-1111-1111", "[CARD]"},
		{"3782 822463 10005", "[CARD]"},
		{"6011111111111117", "[CARD]"},
		{"4111 1111 1111 1111 7", "[CARD] 7"},
		{"4111111111111112", "[NUMBER]"},
		{"4111 1111 1111 1112", "4111 1111 1111 1112"},
	})
}

// BRD: FR-RED-10
func TestSINs(t *testing.T) {
	run(t, Defaults(), []tc{
		{"NAS 130 692 544", "NAS [SIN]"},
		{"NAS 130-692-544", "NAS [SIN]"},
		{"NAS 130692544", "NAS [SIN]"},
		{"NAS 130692545", "NAS 130692545"},
		{"NAS 046 454 286", "NAS 046 454 286"},
		{"NAS 800000006", "NAS 800000006"},
	})
}

// BRD: FR-RED-11
func TestHealthCardsQC(t *testing.T) {
	run(t, Defaults(), []tc{
		{"RAMQ TREM84030712", "RAMQ [HEALTH-CARD]"},
		{"RAMQ TREM 8403 0712", "RAMQ [HEALTH-CARD]"},
	})
}

// BRD: FR-RED-12
func TestHealthCardsON(t *testing.T) {
	run(t, Defaults(), []tc{
		{"OHIP: 1234-567-890-AB", "OHIP: [HEALTH-CARD]"},
		{"Carte santé 1234567890", "Carte santé [HEALTH-CARD]"},
		{"health card number 1234 567 890", "health card number [HEALTH-CARD]"},
		{"ref 1234-567-890", "ref 1234-567-890"},
	})
}

// BRD: FR-RED-13
func TestLicences(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Permis T6516-070784-08", "Permis [LICENCE]"},
		{"Permis T651607078408", "Permis [LICENCE]"},
		{"Licence A1234-56789-01234", "Licence [LICENCE]"},
		{"Licence A12345678901234", "Licence [LICENCE]"},
	})
}

// BRD: FR-RED-14
func TestPassports(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Passport number: AB123456", "Passport number: [PASSPORT]"},
		{"No de passeport GK654321", "No de passeport [PASSPORT]"},
		{"Order AB123456", "Order AB123456"},
	})
}

// BRD: FR-RED-15
func TestDOBs(t *testing.T) {
	run(t, Defaults(), []tc{
		{"DOB: 1984-03-07", "DOB: [DOB]"},
		{"née le 7 mars 1984", "née le [DOB]"},
		{"Date of birth: March 7, 1984", "Date of birth: [DOB]"},
		{"born 07/03/1984 in Laval", "born [DOB] in Laval"},
		{"Date de naissance : 1er janvier 1990", "Date de naissance : [DOB]"},
		{"Meeting 1984-03-07", "Meeting 1984-03-07"},
	})
}

// BRD: FR-RED-16
func TestAccounts(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Transit 12345-003", "Transit [ACCOUNT]"},
		{"Policy no. AB-77421", "Policy no. [ACCOUNT]"},
		{"Numéro de compte : 004-1234", "Numéro de compte : [ACCOUNT]"},
		{"Your account ending in 7731", "Your account ending in [ACCOUNT]"},
		{"Your account is ready", "Your account is ready"},
	})
}

// BRD: FR-RED-17
func TestPostalCodes(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Montréal H2X 1Y4", "Montréal [POSTAL]"},
		{"montréal h2x1y4", "montréal [POSTAL]"},
		{"D1A 1A1", "D1A 1A1"},
	})
}

// BRD: FR-RED-18
func TestAddresses(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Ship to 123 Main Street, Apt 4 today", "Ship to [ADDRESS] today"},
		{"Bureau au 4500, rue Sainte-Catherine Ouest", "Bureau au [ADDRESS]"},
		{"1200 boulevard René-Lévesque", "[ADDRESS]"},
		{"We have 3 Dogs", "We have 3 Dogs"},
	})
	off := Defaults()
	off.StreetAddresses = false
	run(t, off, []tc{
		{"123 Main Street, Apt 4", "123 Main Street, Apt 4"},
		{"4500, rue Sainte-Catherine", "4500, rue Sainte-Catherine"},
	})
}

// BRD: FR-RED-19
func TestPhones(t *testing.T) {
	run(t, Defaults(), []tc{
		{"(514) 555-0199 poste 12", "[PHONE]"},
		{"+1 514 555 0199", "[PHONE]"},
		{"1-800-555-0199 ext. 4", "[PHONE]"},
		{"514.555.0199", "[PHONE]"},
		{"call 5145550199 x22", "call [PHONE]"},
	})
	off := Defaults()
	off.Phone = false
	run(t, off, []tc{{"(514) 555-0199 poste 12", "(514) 555-0199 poste 12"}})
}

// BRD: FR-RED-20
func TestLongNumbers(t *testing.T) {
	run(t, Defaults(), []tc{{"Reference 123456789012", "Reference [NUMBER]"}, {"Order 123456789", "Order 123456789"}})
	off := Defaults()
	off.LongNumbers = false
	run(t, off, []tc{{"Reference 123456789012", "Reference 123456789012"}})
}

// BRD: FR-RED-21
func TestEmails(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Write to Jean.Tremblay+news@Mail.Example.", "Write to [EMAIL@mail.example]."},
		{"a@b", "a@b"},
	})
	drop := Defaults()
	drop.DropEmailDomain = true
	run(t, drop, []tc{{"Write to jean@mail.example", "Write to [EMAIL]"}})
}

// BRD: FR-RED-22
func TestSSNs(t *testing.T) {
	run(t, Defaults(), []tc{
		{"SSN: 123-45-6789", "SSN: [SSN]"},
		{"Social Security number 123456789", "Social Security number [SSN]"},
		{"ref 123-45-6789", "ref 123-45-6789"},
	})
}

// BRD: NFR-RED-1
func TestDeterministic(t *testing.T) {
	for _, in := range corpus(t) {
		a, ca := Redact(in, Defaults())
		b, cb := Redact(in, Defaults())
		if a != b || len(ca) != len(cb) {
			t.Fatalf("not deterministic on %q", in)
		}
	}
	mod, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`(?i)tensorflow|onnx|torch|gorgonia|llama|openai|anthropic|huggingface`).Match(mod) {
		t.Error("go.mod requires an ML module")
	}
}

// BRD: NFR-RED-2
func TestGolden(t *testing.T) {
	for _, name := range []string{"bank-statement", "2fa"} {
		in := read(t, name+".txt")
		want := read(t, name+".golden")
		got, _ := Redact(in, Defaults())
		if *update {
			if err := os.WriteFile(filepath.Join("testdata", name+".golden"), []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if got != want {
			t.Errorf("%s: golden mismatch\n got:\n%s\nwant:\n%s", name, got, want)
		}
		for _, v := range strings.Split(strings.TrimSpace(read(t, name+".seeded")), "\n") {
			if v = strings.TrimSpace(v); v != "" && strings.Contains(got, v) {
				t.Errorf("%s: seeded value %q survives", name, v)
			}
		}
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- fixed test fixtures
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// corpus returns the ordinary messages, one per block separated by a line
// holding only "---".
func corpus(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, m := range strings.Split(read(t, "ordinary.txt"), "\n---\n") {
		if m = strings.TrimSpace(m); m != "" {
			out = append(out, m)
		}
	}
	return out
}

var maximalDigits = regexp.MustCompile(`\d+`)

// BRD: NFR-RED-3
func FuzzRedact(f *testing.F) {
	for _, s := range []string{
		"4111 1111 1111 1111 7", "x4532015112830366y", "GB82 WEST 1234 5698 7654 32", "code: AB12-CD34",
		"[link: 4532015112830366.example]", "a@4532015112830366.example", "SSN: 130692544", "4500, rue Sainte-Catherine",
	} {
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, in string, drop bool) {
		o := Defaults()
		o.DropEmailDomain = drop
		out, _ := Redact(in, o)
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 from %q", in)
		}
		for _, run := range maximalDigits.FindAllString(out, -1) {
			if len(run) >= 13 && len(run) <= 19 && luhn(run) {
				t.Fatalf("Luhn-valid run %q left in %q", run, out)
			}
		}
	})
}

func TestLargeInputIsLinear(t *testing.T) {
	in := strings.Repeat("4111111111111111 a@b.example code 1234 (514) 555-0199 ", 5000)
	start := time.Now()
	out, c := Redact(in, Defaults())
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("256 KiB took %v", d)
	}
	if c["CARD"] != 5000 || strings.Contains(out, "4111") {
		t.Errorf("counts %v", c)
	}
}

func TestReviewCases(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Your code: abcd", "Your code: [CODE]"},
		{"Your code below: X7K2", "Your code below: [CODE]"},
		{"Votre code est voici abcdef", "Votre code est voici [CODE]"},
		{"IBAN gb82west12345698765432", "IBAN [IBAN]"},
		{"IBAN Gb82 West 1234 5698 7654 32", "IBAN [IBAN]"},
		{"Ship to 123 main street today", "Ship to [ADDRESS] today"},
		{"Ship to 123 René-Lévesque Boulevard", "Ship to [ADDRESS]"},
		{"4500, rue sainte-catherine et on mange", "[ADDRESS] et on mange"},
		{"Meet at 12 Elm Drive", "Meet at [ADDRESS]"},
		{"2 kids crossed the street", "2 kids crossed the street"},
		{"we drove 400 km on the road", "we drove 400 km on the road"},
		{"[EMAIL@4532-0151-1283-0366.example]", "[[EMAIL]]"},
		{"[link: 4532-0151-1283-0366.example]", "[link: [CARD].example]"},
		{"write to a@4532-0151-1283-0366.example", "write to [EMAIL]"},
	})
}

func TestSecondReviewCases(t *testing.T) {
	run(t, Defaults(), []tc{
		{"Your code: AbCd", "Your code: [CODE]"},
		{"Your code: Below", "Your code: Below"},
		{"Write to josé@münchen.example.", "Write to [EMAIL@münchen.example]."},
		{"RAMQ trem 8403 0712", "RAMQ [HEALTH-CARD]"},
		{"OHIP 1234-567-890-ab", "OHIP [HEALTH-CARD]"},
		{"Permis t6516-070784-08", "Permis [LICENCE]"},
		{"Licence a1234-56789-01234", "Licence [LICENCE]"},
		{"passport gk654321", "passport [PASSPORT]"},
	})
}
