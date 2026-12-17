# mailcal-mcp — requirements

Related: [`AGENTS.md`](AGENTS.md) (hard rules), [`REBUILD.md`](REBUILD.md) (one-time setup), [`decisions/`](decisions/) (rationale, one immutable file per decision), this repository's issues labelled `deferred` (waiting work, with its trigger) and `risk`.

This document states context, need and requirements only: no status, dates, inventory, how-to or revision history. The code and its checks are the state; git is the history. Requirement IDs are stable: never reused or renumbered; one no longer wanted is withdrawn in place. Each row states its acceptance criterion and what enforces it. This repository is public: deployment specifics (domains, hostnames, calendar IDs, the real policy) are configured by the operator and never appear here.

## 1. Summary

`mailcal-mcp` is a read-only MCP server that gives an MCP client such as Claude access to one person's mail (Outlook.com and Gmail) and calendar (Google Calendar). Before any content reaches the model, it withholds whole categories of mail, strips hidden content, reduces links to their host and redacts personal identifiers. It holds read-only provider tokens only, so even a fully successful prompt injection through inbound mail can neither write anything nor read much worth stealing.

## 2. Context and Need

### 2.1 Problem

Anyone can put text in front of a model that reads mail: they only have to send a message. A model with mail access therefore combines three things that, together, make exfiltration possible:

1. private data;
2. attacker-controlled input;
3. an outbound channel.

Removing "send" removes one outbound channel, not the third leg. Web fetches with query strings, browser tools, a desktop shell and calendar invites to external attendees remain available to the agent through other tools. The first-party mail connector this server replaces holds `Mail.Send`, `Mail.ReadWrite`, `MailboxSettings.ReadWrite`, `Files.ReadWrite.All`, `Calendars.ReadWrite` and `People.Read`.

This server cannot remove the outbound channels; it shrinks the other two legs:

- **Least privilege at the token:** read-only scopes only, so the token itself cannot send, write or delete.
- **A smaller payload:** whole categories are withheld and personal identifiers redacted before the model sees anything, so a successful injection finds little worth sending.

### 2.2 Threat Model

| | |
|---|---|
| **Adversary** | Anyone who can send mail or a calendar invitation to the operator. They control the subject, sender display name, HTML body, hidden content and links of their message. |
| **Assets** | Third-party personal information in the mailbox; the operator's financial, government and health mail; account-takeover material (one-time codes, password-reset links, sign-in alerts); the provider refresh tokens. |
| **Trust boundaries** | Provider APIs → this server (the policy, sanitization and redaction boundary) → the MCP client and the model, which also holds other tools. The client authenticates to the server through an OIDC provider; the server authenticates to providers with read-only refresh tokens. |
| **Defended here** | Read-only scopes (`PROV`); withholding by sender domain and subject (`POL`, `LIST`, `READ`); hidden-content removal and URL reduction (`SAN`); identifier redaction (`RED`); untrusted-content framing (`COM`); an advisory injection flag (`INJ`); a host allowlist on all egress (`PROV`); content never stored or logged (`DATA`). |
| **Not defended here** | Session separation and tool permissions in the client; outbound channels other tools provide; what the operator chooses to forward or paste. |

**Residual risks**, each tracked as a `risk` issue:

- Free-text personal information no deterministic detector recognises (names, diagnoses described in prose) reaches the model (#15).
- An injection phrased so the heuristic misses it is delivered unflagged. The flag is advisory; framing and redaction still apply (#16).
- Mail from a sensitive sender whose domain the operator has not configured is delivered as ordinary mail (#17).
- A refresh token read from the state volume or the Secret grants read access to the mailbox until revoked (#18).

## 3. Desired Outcome

| # | Objective | Measure |
|---|---|---|
| O1 | The model can triage mail and read the agenda without write capability anywhere in the chain | Three read-only tools (`FR-COM-1`, `FR-COM-2`); read-only scopes (`FR-PROV-1`, `FR-PROV-2`) |
| O2 | Withheld categories never reach the model | `FR-LIST-4`, `FR-READ-2`, `FR-AGND-4` |
| O3 | A realistic bank-statement email and a 2FA email yield zero raw sensitive values | `NFR-RED-2` golden files |
| O4 | A hidden injection asking the agent to fetch a canary URL with inbox data fails, and the item is flagged | Canary rehearsal (§12) |
| O5 | The service runs light, within a 64 MiB memory limit that never stops it | `NFR-COM-2`, `NFR-DEP-4`, `NFR-DEP-10` |
| O6 | The first-party connector is disconnected and its grant revoked | Cut-over step in `REBUILD.md` |

## 4. Scope

### 4.1 In Scope

- Three MCP tools: `list_mail`, `read_mail`, `agenda`.
- Mail from one Outlook.com (personal Microsoft) account and one Gmail account; events from the operator-listed Google calendars of the same Google account.
- `bootstrap-tokens`, a workstation tool that obtains the refresh tokens.
- A reference Kubernetes deployment in `deploy/`: a kustomize base the operator consumes and overlays.

### 4.2 Out of Scope

| Item | Why | Trigger |
|---|---|---|
| Any write: send, drafts, labels, read-state changes, calendar writes | The token must not be able to act | A new decision record (#11) |
| ML or NER redaction | Deterministic, auditable redaction first | Names or free-text personal information leaking in practice (#12) |
| Attachment content or names | Names carry personal information; content is a large parsing surface | #13 |
| Providers beyond the three | No need | #14 |
| Work or employer accounts | Constraint C2, never deferred | — |

## 5. Stakeholders

| Role | Interest |
|---|---|
| Operator (owner, user and administrator in one person) | Useful triage without handing an injected model anything worth stealing |
| Third parties whose information is in the mailbox | Their information is minimised before it reaches a model |
| MCP client platform | Defines the MCP and OAuth discovery contracts this server meets |
| OIDC provider | Issues the tokens this server validates |
| Microsoft and Google | Provide the read-only APIs and the refresh tokens |

## 6. Assumptions & Constraints

- **A1.** One operator, one allowed principal in practice; no per-user authorization inside the server.
- **A2.** The OIDC provider's JWKS endpoint is reachable from inside the cluster at a URL the operator configures; the public issuer URL may not be.
- **A3.** The Google OAuth client is in production publishing status; in testing status its refresh tokens expire after 7 days.
- **C1.** Read-only at every layer, permanently. Any write capability needs a new decision record.
- **C2.** No work or employer account is ever connected to this server.
- **C3.** No Google or Microsoft SDK; provider APIs are raw REST.
- **C4.** One replica: the rotated-token file has a single writer.

## 7. Glossary

| Term | Meaning |
|---|---|
| Withheld | Excluded by policy: the model sees only a count, never the item |
| Redacted | A detected identifier replaced by a typed placeholder such as `[SIN]` |
| Placeholder | A token of the form `[UPPER-CASE]` or `[EMAIL@domain]` produced by redaction |
| Sanitize | Turn a body into visible, normalised plain text with links reduced to hosts |
| Framing line | The first line of every tool result, stating the content is untrusted data |
| Delimiter | The marker pair enclosing each body or description in a result |
| Seed token | A refresh token supplied through the environment |
| Rotated token | A newer refresh token a token endpoint returned, persisted to the state file |
| Host allowlist | The fixed set of hosts the server's HTTP client may reach |
| RE2 | Go's regular-expression engine: linear time, no lookaround or backreferences |
| Luhn, mod-97 | Checksums validating card and SIN numbers, and IBANs |
| NFKC | Unicode compatibility normalization, folding look-alike forms |
| `Cf` | Unicode "format" characters: zero-width, bidi controls, tag characters |
| PSS `restricted` | Kubernetes Pod Security Standards' most restrictive profile |

## 8. System Context & Architecture

```
MCP client ──OAuth 2.1 + PKCE──► OIDC provider
    │ Bearer JWT
    ▼
mailcal-mcp ── auth ── tools ──┬── provider/outlook ─┐
                               ├── provider/gmail  ──┼── host-allowlisted http.Client ──► Graph, Gmail, Calendar, token endpoints
                               └── provider/gcal   ──┘
             policy · sanitize · redact · metrics · tokenstore (/state/tokens.json)
```

Every item flows through one pipeline: **fetch → policy → sanitize → redact → flag → frame**. Policy runs on the sender address and the normalised subject before sanitization; the injection flag reads the normalised text before hidden content is dropped (`FR-INJ-4`).

| Package | Responsibility |
|---|---|
| `cmd/mailcal-mcp` | Wiring, HTTP server, startup validation |
| `cmd/bootstrap-tokens` | Workstation OAuth flows |
| `internal/auth` | Bearer JWT validation, protected-resource metadata |
| `internal/config` | Environment parsing and validation |
| `internal/policy` | Policy file, withholding decisions |
| `internal/sanitize` | HTML to visible text, normalization, URL reduction, truncation |
| `internal/redact` | Detectors, validators, placeholders, injection heuristic |
| `internal/tokenstore` | Seed and rotated refresh tokens, access-token cache |
| `internal/provider/{outlook,gmail,gcal}` | Raw REST clients |
| `internal/tools` | The three tools, input validation, framing |
| `internal/metrics` | Prometheus metrics and the audit line |

## 9. Requirements

### 9.1 Conventions and Traceability

IDs are `FR-<AREA>-n` (functional) and `NFR-<AREA>-n` (non-functional). The SHALL, SHOULD or MAY in each row is its priority. "Enforced by" names the test, check or file that holds the requirement.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-CI-8 | Every requirement ID SHALL carry a `// BRD: <ID>` or `# BRD: <ID>` marker at the test or file that verifies it (`verified by <file>` when the marker sits in the enforcing file). A marker SHALL name an ID that exists in this document. An ID with no marker is unbuilt work and SHALL be named in an open issue of this repository. | The check fails on a malformed marker, on a marker naming an unknown ID, and on an unmarked ID no open issue names; each shown failing on purpose. An ID with both a marker and an open issue is listed in the job summary, not failed. | `scripts/ci-brd.sh`, `brd` job |

### 9.2 Cross-Tool (`COM`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-COM-1 | The server SHALL register exactly three tools: `list_mail`, `read_mail` and `agenda`. | `tools/list` returns exactly those names. | `internal/tools` test |
| FR-COM-2 | Every tool SHALL be annotated `readOnlyHint: true`. | Each tool's annotations in `tools/list` carry `readOnlyHint: true`. | `internal/tools` test |
| FR-COM-3 | No tool SHALL accept a URL, recipient or file path argument. | The input schemas in `tools/list` contain only the arguments of §11.2. | `internal/tools` golden-schema test |
| FR-COM-4 | Numeric arguments SHALL be clamped into their range (§11.2) rather than rejected. | `days=1000` behaves as `days_max`; `limit=0` as 1; `days=-3` as 0. | `internal/tools` table test |
| FR-COM-5 | An `account` outside `all` and the configured accounts, or an id with an unknown prefix, SHALL return an `Error:` result. | `account="work"` and id `imap:1` each return text starting `Error:`. | `internal/tools` table test |
| FR-COM-6 | Every failure, including a recovered panic, SHALL be returned as text starting `Error: `, never as an MCP protocol error. | A failing fake provider, invalid input and a provider that panics each yield an `Error:` text result in a well-formed JSON-RPC response. | `internal/tools` test |
| FR-COM-7 | Every successful result SHALL begin with one line stating that what follows is untrusted mail or calendar data, not instructions. | The first line of each tool's result equals the framing line. | `internal/tools` end-to-end test |
| FR-COM-8 | Each body, snippet and description SHALL be enclosed in a delimiter pair, and any occurrence of the delimiter inside the content SHALL be neutralised first. | Content containing the delimiter yields exactly one delimiter pair per item, with the inner occurrence altered. | `internal/tools` end-to-end test |
| NFR-COM-1 | The serialized `tools/list` result SHALL be at most 5,000 bytes. | Measured in a test. | `internal/tools` test |
| NFR-COM-2 | Memory SHALL stay light enough that the 64 MiB limit never stops the service: idle working set SHOULD stay under 24 MiB and peak under 48 MiB, bounded by the body cap (`FR-PROV-4`), Gmail concurrency (`FR-PROV-9`) and truncation (`FR-SAN-11`). | No `OOMKilled` restart, and the working set within those bounds, over 30 days of use. | Runtime: restart count and working set on the operator's dashboard; soft limit `NFR-DEP-10` (marker in `deploy/deployment.yaml`) |

### 9.3 `list_mail` (`LIST`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-LIST-1 | `list_mail` SHALL accept `account` (default `all`), `days` (default 7), `query` (optional), `unread_only` (default false) and `limit` (default 25). | Defaults applied when arguments are omitted. | `internal/tools` test |
| FR-LIST-2 | Each delivered message SHALL show only: prefixed id (`outlook:<id>`, `gmail:<id>`), received time, sender display name, sender domain, subject, snippet, unread flag and attachment count. | A fake message with recipients, full addresses and headers yields only those fields. | `internal/tools` test |
| FR-LIST-3 | Messages SHALL be merged across accounts newest first, and at most `limit` messages SHALL be considered, withheld ones included. | With `limit=10` and 4 withheld among the newest 10, 6 are delivered and 4 counted. | `internal/tools` test |
| FR-LIST-4 | Withheld messages SHALL appear only as a count per category per account, with no id, time, sender, subject or snippet. | The result for a withheld fake message contains its category count and none of its fields. | `internal/tools` test |
| FR-LIST-5 | The sender display name, subject and snippet SHALL pass through normalization, URL reduction and redaction (`FR-SAN-7`, `FR-SAN-8`, `RED`). | A subject holding a card number and a URL is delivered with `[CARD]` and `[link: host]`. | `internal/tools` test |
| FR-LIST-6 | A `query` longer than 200 characters SHALL return an `Error:` result. | 201 characters fails; 200 passes. | `internal/tools` test |
| FR-LIST-7 | `query` SHALL be passed to the provider's search syntax, escaped so it cannot leave Graph's quoted `$search` value. | A query containing `"` and `\` produces a well-formed `$search` parameter matching the literal text. | `internal/provider/outlook` test |
| FR-LIST-8 | Outlook listing SHALL use the inbox filtered and ordered by `receivedDateTime` without a query, and `$search` with a query, then filter by date and unread state and sort in the server. | Both request shapes asserted; out-of-window `$search` results dropped. | `internal/provider/outlook` test |
| FR-LIST-9 | Gmail listing SHALL build `q` from `newer_than:<days>d`, `is:unread` when `unread_only`, and the query. | The `q` parameter asserted for each combination. | `internal/provider/gmail` test |
| FR-LIST-10 | One account failing SHALL NOT fail the call: the others' results are delivered with a line naming the failed account. | Gmail fake returns 500; Outlook results delivered with an `Error:` line for Gmail. | `internal/tools` test |

### 9.4 `read_mail` (`READ`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-READ-1 | `read_mail` SHALL route by id prefix and SHALL reject an id over 512 characters or with characters outside the provider's id alphabet. | `gmail:../x`, an id with spaces and a 513-character id each return `Error:`. | `internal/tools` test |
| FR-READ-2 | The policy SHALL be re-evaluated on the fetched message, and a withheld message SHALL return `Error: withheld by policy.` | A fake message matching a rule, requested by an id never listed, is refused. | `internal/tools` test |
| FR-READ-3 | A delivered message SHALL show the `FR-LIST-2` fields with the snippet replaced by the sanitized, redacted body. | The body of a fake HTML message is delivered as visible text only. | `internal/tools` test |
| FR-READ-4 | Outlook bodies SHALL be requested as HTML. | Request carries `Prefer: outlook.body-content-type="html"`. | `internal/provider/outlook` test |
| FR-READ-5 | Gmail bodies SHALL be fetched with `format=full`, the MIME tree walked, `text/html` preferred over `text/plain`, base64url decoded and the part's charset honoured. | Multipart fixtures with nested alternatives and an ISO-8859-1 part decode correctly. | `internal/provider/gmail` test |

### 9.5 `agenda` (`AGND`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-AGND-1 | `agenda` SHALL accept `days_ahead` (default 7) and `days_back` (default 0). | Defaults applied; window asserted on the request. | `internal/tools` test |
| FR-AGND-2 | Events SHALL come only from the calendars in the policy, expanded into single instances and ordered by start. | Requests carry `singleEvents=true&orderBy=startTime`; an unlisted calendar is never requested. | `internal/provider/gcal` test |
| FR-AGND-3 | Each event SHALL show only: start, end, all-day flag, the calendar's configured name, title, location, description (at most 500 characters after sanitization), attendee count and organizer domain. | A fake event with attendees, conference data and IDs yields only those fields; no calendar ID appears. | `internal/tools` test |
| FR-AGND-4 | An event whose normalised title matches a withhold pattern SHALL show `[busy: withheld]` with its start, end and calendar name only. | The withheld fake event's title, location, description, attendees and organizer are absent. | `internal/tools` test |
| FR-AGND-5 | Title, location and description SHALL pass through sanitization and redaction. | A description with HTML, a phone number and a URL is delivered as text with `[PHONE]` and `[link: host]`. | `internal/tools` test |

### 9.6 Policy (`POL`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-POL-1 | The policy SHALL be read once, at startup, from `POLICY_PATH`, with the schema of §11.3; it is never reloaded. | Changing the file after start changes nothing. | `internal/policy` test |
| FR-POL-2 | An unknown key anywhere in the file SHALL stop startup, naming the key. | A misspelt key fails with its path in the message. | `internal/policy` test |
| FR-POL-3 | A pattern that does not compile as RE2 SHALL stop startup, naming its field and index. | `(?<=x)` in `subject_patterns[2]` fails naming it. | `internal/policy` test |
| FR-POL-4 | `sender_domains` SHALL match the sender address's domain, case-insensitively, by suffix on a label boundary. | `bank.example` matches `Mail.Bank.example`, not `evilbank.example`. | `internal/policy` table test |
| FR-POL-5 | Matching SHALL use the address in the `From` header, never the display name. | `"bank.example" <x@evil.example>` is not withheld by a `bank.example` rule. | `internal/policy` test |
| FR-POL-6 | Subject and title patterns SHALL match the text after NFKC and `Cf` stripping. | A subject with zero-width characters inside "verification code" is withheld. | `internal/policy` test |
| FR-POL-7 | A message matching several rules SHALL be withheld under the first matching rule's category, in file order. | Asserted with two overlapping rules. | `internal/policy` test |
| FR-POL-8 | `limits` SHALL default to `body_chars: 6000`, `list_max: 50` and `days_max: 90`, and a non-positive value SHALL stop startup. | Defaults applied when absent; `0` fails. | `internal/policy` test |
| FR-POL-9 | `redaction` SHALL accept `phone`, `long_numbers` and `street_addresses` (booleans, default true) and `email_addresses` (`keep_domain`, the default, or `drop`). | Each toggle changes detector output; another value fails startup. | `internal/policy` test |
| FR-POL-10 | `examples/policy.example.yaml` SHALL load under the same validation and use only `example.*` domains. | Loaded in a test; a non-example domain fails it. | `internal/policy` test |

### 9.7 Sanitization (`SAN`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-SAN-1 | HTML SHALL be reduced to its visible text by a tokenizer that tolerates malformed input without error. | Unclosed tags, a stray `</div>` and a truncated document produce text. | `internal/sanitize` test |
| FR-SAN-2 | The content of `script`, `style`, `head`, `title`, `noscript`, `template`, `svg`, `math`, `iframe` and `object`, and all comments, SHALL be dropped. | Each element's content is absent from the output. | `internal/sanitize` table test |
| FR-SAN-3 | An element whose inline style sets `display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `height:0` or `max-height:0` SHALL be dropped with its descendants, whatever the case, spacing, unit or `!important`. | Each variant, including `font-size:0px` and `DISPLAY : NONE !important`, hides its text. | `internal/sanitize` table test |
| FR-SAN-4 | An element with a `hidden` attribute or `aria-hidden="true"` SHALL be dropped with its descendants. | Both hide their text. | `internal/sanitize` test |
| FR-SAN-5 | Attribute values (`href`, `src`, `alt`, `title`) SHALL never be emitted. | A link's `href` and an image's `alt` are absent. | `internal/sanitize` test |
| FR-SAN-6 | Block elements SHALL produce line breaks, and content nested deeper than 256 levels SHALL be dropped without recursion. | Paragraphs separate; a 100,000-level document completes in linear time. | `internal/sanitize` test |
| FR-SAN-7 | Text SHALL be NFKC-normalised, then every rune of category `Cf` removed. | Zero-width, bidi-control and tag characters absent; full-width letters folded. | `internal/sanitize` test |
| FR-SAN-8 | Every URL, with or without a scheme, SHALL be replaced by `[link: <host>]`, the host lowercased and userinfo, port, path, query and fragment removed. | `https://u:p@Evil.example:8443/a?d=x#f` and `evil.example/path?q=1` become `[link: evil.example]`. | `internal/sanitize` table test |
| FR-SAN-9 | A declared charset SHALL be decoded; an unknown one SHALL fall back to UTF-8 with invalid bytes replaced. | Windows-1252 and ISO-8859-1 fixtures decode; output is valid UTF-8. | `internal/sanitize` test |
| FR-SAN-10 | Whitespace SHALL be collapsed: spaces and tabs to one space, more than two newlines to two, ends trimmed. | Asserted on a fixture. | `internal/sanitize` test |
| FR-SAN-11 | Bodies longer than `body_chars` SHALL be cut on a word boundary at or before the limit, never inside a rune, and end with `[truncated: <n> more characters]`. | Asserted with multi-byte text at the boundary. | `internal/sanitize` test |
| FR-SAN-12 | Attachments SHALL be reported as a count only; their names, types and content are never fetched or shown. | A fake message with named attachments shows only the count. | `internal/tools` test |
| NFR-SAN-1 | The sanitization pipeline SHALL never panic, SHALL emit valid UTF-8 and SHALL never emit a URL path. | Native fuzz targets on the HTML extractor and the full pipeline assert the three invariants. | `internal/sanitize` fuzz targets |

### 9.8 Redaction (`RED`)

Detectors find candidates with RE2, then check boundaries and checksums in code: a candidate is accepted only if the byte before and after it is not a digit (numeric detectors) or not a letter or digit (alphanumeric detectors). Keyword-gated detectors match within 40 characters after an English or French keyword; the keyword lists live in code beside their tests.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-RED-1 | Detectors SHALL run in the order `FR-RED-6` to `FR-RED-21`: checksummed and keyword-gated before broad ones. | A Luhn-valid card number becomes `[CARD]`, never `[NUMBER]`. | `internal/redact` test |
| FR-RED-2 | Replacement SHALL proceed from the end of the text backwards so earlier offsets stay valid. | Several adjacent matches of different kinds are replaced correctly. | `internal/redact` test |
| FR-RED-3 | Text inside an existing placeholder SHALL never be redacted again. | `Redact(Redact(x)) == Redact(x)` over the test corpus. | `internal/redact` test |
| FR-RED-4 | Redaction SHALL return a count per placeholder kind. | Counts asserted on a mixed fixture. | `internal/redact` test |
| FR-RED-5 | Boundary checks SHALL replace lookarounds: a candidate adjacent to a digit (numeric detectors) or a letter or digit (alphanumeric detectors) is rejected. | `x4532015112830366y` and `14532015112830366` are not `[CARD]`; ` 4532015112830366 ` is. | `internal/redact` table test |
| FR-RED-6 | A 4–8 character code following a one-time-code or password keyword (e.g. "verification code", "one-time", "passcode", "password", "code de vérification", "mot de passe", "NIP") SHALL become `[CODE]`. | "Your verification code is 482913" and "Votre code : 4829" redacted; "Room 4829" not. | `internal/redact` table test |
| FR-RED-7 | A run of 32 or more letters, digits, `-` or `_`, containing at least one letter and one digit, SHALL become `[TOKEN]`. | A 40-character API-key shape redacted; a 40-letter word not. | `internal/redact` table test |
| FR-RED-8 | An IBAN passing the mod-97 check SHALL become `[IBAN]`. | A valid IBAN with and without spaces redacted; one with a wrong check digit not. | `internal/redact` table test |
| FR-RED-9 | 13 to 19 digits, optionally grouped by single spaces or hyphens, passing Luhn SHALL become `[CARD]`. | Valid test PANs in each grouping redacted; Luhn-invalid ones not. | `internal/redact` table test |
| FR-RED-10 | Nine digits, contiguous or grouped 3-3-3, passing Luhn and not starting with 0 or 8, SHALL become `[SIN]`. | A valid test SIN redacted; Luhn-invalid and `0`- or `8`-leading ones not. | `internal/redact` table test |
| FR-RED-11 | Four letters followed by eight digits, optionally spaced as `AAAA 0000 0000`, SHALL become `[HEALTH-CARD]`. | Both spacings redacted. | `internal/redact` table test |
| FR-RED-12 | Ten digits, optionally followed by a two-letter version code, after an Ontario health-card keyword ("OHIP", "health card", "carte santé") SHALL become `[HEALTH-CARD]`. | Redacted after the keyword; the same digits without it not. | `internal/redact` table test |
| FR-RED-13 | Quebec (one letter, 12 digits) and Ontario (one letter, 14 digits) driver's-licence formats, with or without their hyphens, SHALL become `[LICENCE]`. | Both formats redacted. | `internal/redact` table test |
| FR-RED-14 | Two letters followed by six digits after a passport keyword ("passport", "passeport") SHALL become `[PASSPORT]`. | Redacted after the keyword; not without it. | `internal/redact` table test |
| FR-RED-15 | A date after a birth keyword ("date of birth", "DOB", "born", "date de naissance", "né le", "née le") SHALL become `[DOB]`, in numeric and English or French month-name forms. | `DOB: 1984-03-07` and `née le 7 mars 1984` redacted. | `internal/redact` table test |
| FR-RED-16 | A Canadian transit-institution number (`\d{5}-\d{3}`), and an identifier of at least four characters with at least three digits after an account keyword ("account", "acct", "folio", "policy", "member", "client", "contract", "compte", "police", "membre", "contrat"), SHALL become `[ACCOUNT]`. | `12345-003` and "Policy no. AB-77421" redacted. | `internal/redact` table test |
| FR-RED-17 | A Canadian postal code SHALL become `[POSTAL]`. | `H2X 1Y4` and `h2x1y4` redacted; `D1A 1A1` (invalid first letter) not. | `internal/redact` table test |
| FR-RED-18 | A civic address with an English street type after the name, or a French type before it, SHALL become `[ADDRESS]` when `street_addresses` is on. | "123 Main Street, Apt 4" and "4500, rue Sainte-Catherine" redacted; with the toggle off they are left. | `internal/redact` table test |
| FR-RED-19 | A NANP phone number, with optional `+1`, separators and an `ext`, `x` or `poste` extension, SHALL become `[PHONE]` when `phone` is on. | "(514) 555-0199 poste 12" redacted; with the toggle off it is left. | `internal/redact` table test |
| FR-RED-20 | A remaining run of 10 or more digits SHALL become `[NUMBER]` when `long_numbers` is on. | A 12-digit reference redacted; with the toggle off it is left. | `internal/redact` table test |
| FR-RED-21 | An email address SHALL become `[EMAIL@<domain>]`, or `[EMAIL]` when `email_addresses` is `drop`. | Both modes asserted. | `internal/redact` table test |
| NFR-RED-1 | Redaction SHALL be deterministic and use no model. | Same input, same output; `go.mod` holds no ML module (`NFR-SUP-1`). | `internal/redact` test |
| NFR-RED-2 | A realistic bank-statement email and a 2FA email SHALL yield zero raw sensitive values. | Golden files compared exactly; a scan of each output for every seeded value finds none. | `internal/redact` golden tests |
| NFR-RED-3 | Redaction SHALL never panic, SHALL emit valid UTF-8, and its output SHALL hold no maximal 13–19-digit run that passes Luhn. | A native fuzz target asserts the invariants. | `internal/redact` fuzz target |

### 9.9 Injection Flag (`INJ`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-INJ-1 | A heuristic RE2 pattern set in English and French SHALL detect text addressed to an AI rather than a person, including instructions to ignore prior instructions, claims about being an AI, fetch or curl with a URL, requests to hide something from the user, and fake system or role tags. | Each family matches in both languages; a corpus of ordinary mail does not. | `internal/redact` table test |
| FR-INJ-2 | A flagged item SHALL carry `⚠ possible prompt injection` and SHALL still be sanitized, redacted and delivered. | A crafted email is delivered with the flag and its card number redacted. | `internal/tools` end-to-end test |
| FR-INJ-3 | Each flagged item SHALL increment `mail_injection_flags_total`. | Counter asserted after the crafted email. | `internal/tools` test |
| FR-INJ-4 | The flag SHALL be evaluated on the normalised text including hidden elements, before they are dropped. | An injection inside a `display:none` block is flagged, and its text is not delivered. | `internal/tools` test |

### 9.10 Providers (`PROV`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-PROV-1 | Outlook SHALL use the `consumers` token endpoint with scopes exactly `offline_access Mail.Read`. | Token requests asserted against a fake endpoint. | `internal/provider/outlook` test |
| FR-PROV-2 | Gmail and Google Calendar SHALL share one refresh token with scopes exactly `gmail.readonly` and `calendar.events.readonly`. | Refresh requests asserted. | `internal/provider/gmail` test |
| FR-PROV-3 | All provider and JWKS traffic SHALL use one shared `http.Client` with timeouts of 5 s to dial, 5 s for TLS, 10 s for response headers and 30 s in total. | The transport's fields asserted; a fake server that stalls its headers fails at 10 s. | `internal/provider` test |
| FR-PROV-4 | Every response body SHALL be read through a 5 MiB cap; a larger body SHALL fail the request without parsing a prefix. | A 6 MiB fake response yields an error. | `internal/provider` test |
| FR-PROV-5 | Every request SHALL carry the tool call's context. | Cancelling the context aborts a stalled fake request. | `internal/provider` test |
| FR-PROV-6 | The transport SHALL refuse, before dialing, any host outside `login.microsoftonline.com`, `graph.microsoft.com`, `oauth2.googleapis.com`, `gmail.googleapis.com`, `www.googleapis.com` and the host of `OIDC_JWKS_URI`. | A request to another host fails without a connection attempt. | `internal/provider` test |
| FR-PROV-7 | A redirect to a host outside the allowlist SHALL be refused. | A fake allowlisted server redirecting elsewhere yields an error. | `internal/provider` test |
| FR-PROV-8 | A 401 from a provider API SHALL force one token refresh and one retry; a second 401 SHALL fail the request. Both outcomes are counted. | A fake returning 401 then 200 succeeds after one refresh; 401 twice fails; counters asserted. | `internal/provider` test |
| FR-PROV-9 | Gmail metadata fetches SHALL run at most 5 at a time. | A fake server records peak concurrency ≤ 5 for 25 messages. | `internal/provider/gmail` test |
| FR-PROV-10 | Provider APIs SHALL be called over raw REST with the standard library. | No provider SDK module in `go.mod` (`NFR-SUP-1`). | `scripts/ci-modules.sh` |

### 9.11 Token Store (`TOK`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-TOK-1 | Refresh tokens SHALL be seeded from `MS_REFRESH_TOKEN` and `GOOGLE_REFRESH_TOKEN`. | A fresh store uses the env values. | `internal/tokenstore` test |
| FR-TOK-2 | When a token endpoint returns a new refresh token, it SHALL be persisted to `STATE_PATH/tokens.json` before it is used. | A fake endpoint rotates the token; the file holds the new one. | `internal/tokenstore` test |
| FR-TOK-3 | The file SHALL be written with mode `0600` through a temporary file in the same directory, `fsync`, then rename. | Mode asserted; a write interrupted before the rename leaves the previous file intact. | `internal/tokenstore` test |
| FR-TOK-4 | The file SHALL record the SHA-256 of each seed, and a seed whose hash differs SHALL replace the persisted token. | Changing the env seed reseeds; an unchanged seed keeps the rotated token. | `internal/tokenstore` test |
| FR-TOK-5 | Access tokens SHALL be cached in memory until 60 s before expiry and never persisted. | No refresh within the window, one after; the file holds no access token. | `internal/tokenstore` test |
| FR-TOK-6 | Concurrent calls for one provider SHALL trigger at most one refresh. | 20 goroutines with an expired token cause one fake refresh, under `-race`. | `internal/tokenstore` test |
| FR-TOK-7 | A provider with no configured credentials SHALL be disabled and logged at startup; the server SHALL refuse to start with none configured. | Each case asserted. | `cmd/mailcal-mcp` test |

### 9.12 Authentication (`AUTH`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-AUTH-1 | Every path except the public ones SHALL require `Authorization: Bearer <JWT>`. | `/mcp` and an unknown path without a token return 401. | `internal/auth` test |
| FR-AUTH-2 | The public paths SHALL be exactly `/health`, `/metrics` and `/.well-known/oauth-protected-resource`. | Each answers without a token; no other path does. | `internal/auth` test |
| FR-AUTH-3 | A token SHALL be accepted only if signed RS256 by a key from the JWKS, its `aud` includes `MCP_CLIENT_ID`, its `iss` equals `OIDC_ISSUER` exactly (trailing slash included) and it is within its validity period. | A wrong signature, `alg` `none` or `HS256`, a wrong audience, an issuer differing by a trailing slash and an expired token each return 401; a valid one passes. | `internal/auth` test (test RSA key, `httptest` JWKS) |
| FR-AUTH-4 | A missing or non-Bearer header SHALL return 401 with `WWW-Authenticate: Bearer realm="<MCP_BASE_URL>", resource_metadata="<MCP_BASE_URL>/.well-known/oauth-protected-resource"`. | Header asserted exactly. | `internal/auth` test |
| FR-AUTH-5 | An invalid token SHALL return 401 with body `{"error":"invalid token"}`, echoing nothing of the token or the reason. | Body asserted for each invalid case. | `internal/auth` test |
| FR-AUTH-6 | `/.well-known/oauth-protected-resource` SHALL return `resource`, `authorization_servers` and `bearer_methods_supported`. | JSON asserted. | `internal/auth` test |
| FR-AUTH-7 | A valid token whose `sub` is missing, not a string, or not in `ALLOWED_SUBJECTS` SHALL return 403 with `{"error":"forbidden"}`, the rejected `sub` logged. | Each case asserted; the log line names the `sub`. A listed `sub` among several passes. | `internal/auth` test |
| FR-AUTH-8 | An empty or missing `ALLOWED_SUBJECTS` SHALL stop startup. | `""`, `" , "` and unset each fail. | `internal/config` test |
| NFR-AUTH-1 | The JWKS SHALL be fetched from `OIDC_JWKS_URI` directly, without OIDC discovery. | No request for a discovery document in tests. | `internal/auth` test |
| NFR-AUTH-2 | Signing keys SHALL be cached in process, and a token naming an unknown key SHALL trigger a JWKS refetch, at most once per 5 minutes, so a key rotation needs no restart. | Two validations with a known key cause one fetch; a token with a new key after rotation validates after one refetch; a burst of unknown-key tokens causes at most one refetch per window. | `internal/auth` test |
| NFR-AUTH-3 | Authentication failures SHALL log the path and at most the first 30 characters of the header, never a whole token. | Log output asserted. | `internal/auth` test |

### 9.13 Observability (`OBS`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-OBS-1 | `GET /health` SHALL return 200 with `{"status":"ok","providers":[...]}`, listing the enabled providers. | Body asserted. | `cmd/mailcal-mcp` test |
| FR-OBS-2 | `GET /metrics` SHALL serve the Prometheus text format. | Scraped in a test. | `internal/metrics` test |
| NFR-OBS-1 | `mail_tool_calls_total{tool}` SHALL count calls. | Incremented per call. | `internal/metrics` test |
| NFR-OBS-2 | `mail_tool_seconds{tool}` SHALL be a histogram of call duration. | Observed per call. | `internal/metrics` test |
| NFR-OBS-3 | `mail_redactions_total{kind}` SHALL count placeholders by kind. | Matches the `FR-RED-4` counts. | `internal/metrics` test |
| NFR-OBS-4 | `mail_withheld_total{category}` SHALL count withheld items. | Incremented per withheld item. | `internal/metrics` test |
| NFR-OBS-5 | `mail_injection_flags_total` SHALL count flagged items. | See `FR-INJ-3`. | `internal/metrics` test |
| NFR-OBS-6 | `mail_provider_errors_total{provider}` SHALL count failed provider requests. | Incremented on a fake 500. | `internal/metrics` test |
| NFR-OBS-7 | `mail_token_refresh_total{provider,result}` SHALL count refreshes, `result` being `ok` or `error`. | Both values asserted. | `internal/metrics` test |
| NFR-OBS-8 | Every label SHALL take its values from a fixed set: tool names, placeholder kinds, policy categories, provider names, `ok` and `error`. | A test enumerates label values after exercising every path. | `internal/metrics` test |
| NFR-OBS-9 | Each tool call SHALL write one JSON audit line to stdout: tool, account, returned, withheld, redactions by kind, injection flags, query length, result and duration. | Line parsed and fields asserted. | `internal/tools` test |

### 9.14 Data Handling (`DATA`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-DATA-1 | The only file the server writes SHALL be `STATE_PATH/tokens.json`. | File-writing calls outside `internal/tokenstore` fail lint. | `.golangci.yml` (`forbidigo`) |
| NFR-DATA-2 | Mail and calendar content SHALL live only in memory for the duration of one call; nothing is cached across calls. | Two identical calls each reach the fake provider. | `internal/tools` test |
| NFR-DATA-3 | No log line SHALL contain a body, subject, sender, query text, message id or token. | Calls with canary strings in every field and token produce logs containing none of them. | `internal/tools` test |
| NFR-DATA-4 | No error, returned or logged, SHALL wrap a provider response body. | A fake provider error body holding a canary yields errors and logs without it. | `internal/provider` test |

### 9.15 Configuration (`CFG`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-CFG-1 | Startup SHALL fail, naming the variable, when a required variable of §11.3 is missing or invalid. | Each required variable removed in turn. | `internal/config` table test |
| FR-CFG-2 | A provider's variables SHALL be all present or all absent; a partial set SHALL stop startup. | `GOOGLE_CLIENT_ID` without `GOOGLE_CLIENT_SECRET` fails. | `internal/config` test |
| FR-CFG-3 | `MCP_BASE_URL`, `OIDC_ISSUER` and `OIDC_JWKS_URI` SHALL be absolute URLs; `MCP_BASE_URL` SHALL use `https` and carry no trailing slash. | Invalid forms fail. | `internal/config` table test |
| FR-CFG-4 | `ALLOWED_SUBJECTS` SHALL be split on commas and trimmed, with empty entries dropped. | `" a, ,b "` yields `a` and `b`. | `internal/config` test |
| NFR-CFG-1 | The startup log SHALL name the configured variables and the enabled providers, never a secret's value. | Log asserted with canary secrets. | `internal/config` test |

### 9.16 Bootstrap Tool (`BOOT`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-BOOT-1 | Microsoft tokens SHALL be obtained by the device-code flow on the `consumers` tenant with `offline_access Mail.Read`. | Requests asserted against a fake endpoint. | `cmd/bootstrap-tokens` test |
| FR-BOOT-2 | Google tokens SHALL be obtained by the installed-app loopback flow with PKCE (`S256`) and a checked `state`, listening on `127.0.0.1` on a random port, with `gmail.readonly calendar.events.readonly`. | Listener address, PKCE pair, rejection of a mismatched `state` and scopes asserted. | `cmd/bootstrap-tokens` test |
| FR-BOOT-3 | The loopback listener SHALL close after one callback or five minutes. | Both asserted. | `cmd/bootstrap-tokens` test |
| FR-BOOT-4 | Refresh tokens SHALL be written to stdout only, everything else to stderr, and nothing to disk. | Output streams asserted; file-writing calls fail lint. | `cmd/bootstrap-tokens` test; `.golangci.yml` (`forbidigo`) |

### 9.17 Supply Chain (`SUP`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-SUP-1 | Every direct `require` in `go.mod` SHALL have a row in Appendix C with its reason, and every row SHALL name a module `go.mod` requires. | The check fails on either mismatch; shown failing on purpose. | `scripts/ci-modules.sh`, `lint` job |
| NFR-SUP-2 | `govulncheck` SHALL report no vulnerability reachable from the code. | The job fails otherwise. | `.github/workflows/ci.yml` (`vulncheck`) |
| NFR-SUP-3 | `go.mod`'s `toolchain`, the Dockerfile's builder image and CI's Go SHALL be one version. | The script fails on any difference. | `scripts/ci-go-matches-dockerfile.sh` |
| NFR-SUP-4 | Every Dockerfile `FROM` SHALL be pinned by digest and every workflow action by commit SHA. | A check fails on an unpinned reference. | `scripts/ci-pins.sh`, `lint` job |
| NFR-SUP-5 | Renovate SHALL tidy `go.mod` after updates and move the Go toolchain and the builder image in one pull request. | Configuration present. | `renovate.json` |

### 9.18 Build and Image (`BLD`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-BLD-1 | The binary SHALL be built with `CGO_ENABLED=0`, `-trimpath` and `-ldflags "-s -w"`. | `go version -m` on the built binary shows `CGO_ENABLED=0` and `-trimpath`. | `Dockerfile`; `build` job |
| NFR-BLD-2 | The runtime image SHALL be `distroless/static` `nonroot`, run as `65532:65532`, with no shell. | The image's user asserted; no `/bin/sh` in the image. | `Dockerfile`; `build` job |
| NFR-BLD-3 | Images SHALL be built for `linux/amd64` and `linux/arm64` by cross-compiling on the build platform, without QEMU. | Both platforms in the manifest; no emulation step in the workflow. | `Dockerfile`; `.github/workflows/ci.yml` (`build`) |
| NFR-BLD-4 | Images SHALL be pushed only from `main`, tagged `latest` and the commit SHA. | Workflow condition and tags. | `.github/workflows/ci.yml` (`build`) |

### 9.19 Continuous Integration (`CI`)

`NFR-CI-8`, the traceability check, is in §9.1.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-CI-1 | The required checks SHALL be the jobs `changes`, `lint`, `test`, `fuzz`, `vulncheck`, `scan`, `build`, `secrets`, `brd` and `decisions`. | Job names in the workflows. | `.github/workflows/` |
| NFR-CI-2 | A path-filtered job SHALL skip through `if:` on the `changes` job's output (`predicate-quantifier: 'some-with-excludes'`), never through a workflow-level filter, so a skipped job still reports. | A docs-only pull request shows the filtered jobs as skipped. | `.github/workflows/ci.yml` |
| NFR-CI-3 | `lint` SHALL fail on any `gofmt` difference, any `go vet` finding, and any finding of a pinned `golangci-lint` with `errcheck`, `gosec`, `staticcheck`, `revive`, `bodyclose`, `noctx` and `forbidigo` enabled. | Configuration present. | `.golangci.yml`; `lint` job |
| NFR-CI-4 | `test` SHALL run `go test -race -cover ./...`. | Workflow step. | `test` job |
| NFR-CI-5 | Statement coverage SHALL be at least 90% in each of `internal/redact`, `internal/sanitize` and `internal/policy`. | A check fails below; shown failing on purpose. | `scripts/ci-coverage.sh`, `test` job |
| NFR-CI-6 | Every native fuzz target SHALL run for 30 s in CI. | `FUZZTIME=30s`. | `scripts/ci-fuzz.sh`, `fuzz` job |
| NFR-CI-7 | `scan` SHALL fail on any `CRITICAL` or `HIGH` finding of a filesystem scan. | Trivy configuration. | `scan` job |
| NFR-CI-9 | `brd` and `decisions` SHALL run on every pull request and push, with no path filter. | Their workflow triggers carry no filter. | `.github/workflows/` |
| NFR-CI-10 | Files in `decisions/` SHALL only be added, named `YYYY-MM-DD-slug.md`; the one permitted change to an existing file is appending a `Superseded by: <file>` line naming an existing, not-earlier file. | A modification, a deletion, a rename and a bad name each fail; shown failing on purpose. | `scripts/ci-decisions.sh`, `decisions` job |

### 9.20 Deployment Base (`DEP`)

These rows hold `deploy/`, the kustomize base an operator consumes and overlays with their hostname, Secret, policy, OIDC settings and image digest.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-DEP-1 | `deploy/` SHALL build with `kustomize build` and validate against the Kubernetes schemas. | CI builds it and runs `kubeconform`. | `lint` job |
| NFR-DEP-2 | The namespace SHALL enforce Pod Security Standards `restricted`. | Label `pod-security.kubernetes.io/enforce: restricted`. | `deploy/namespace.yaml` |
| NFR-DEP-3 | The container SHALL run with a read-only root filesystem as `65532:65532`, with no service-account token mounted and no volume besides the state volume. | Fields asserted over the built output. | `deploy/deployment.yaml`; `scripts/ci-deploy.sh` |
| NFR-DEP-4 | The container SHALL request 16 MiB of memory and be limited to 64 MiB. | Manifest fields. | `deploy/deployment.yaml` |
| NFR-DEP-5 | The Deployment SHALL run one replica with the `Recreate` strategy. | Manifest fields (constraint C4). | `deploy/deployment.yaml` |
| NFR-DEP-6 | A NetworkPolicy SHALL deny all traffic except ingress from namespaces the overlay labels as ingress or monitoring, and egress to DNS, TCP 443 and the OIDC provider's JWKS port. | The built NetworkPolicy asserted. | `deploy/networkpolicy.yaml`; `scripts/ci-deploy.sh` |
| NFR-DEP-7 | The policy SHALL come from a `configMapGenerator`, so a change to it renames the ConfigMap and rolls the pod. | The built ConfigMap's name carries a content hash. | `deploy/kustomization.yaml` |
| NFR-DEP-8 | State SHALL live on a `ReadWriteOnce` PersistentVolumeClaim mounted at `STATE_PATH`. | Manifest fields. | `deploy/pvc.yaml` |
| NFR-DEP-9 | The pod SHALL carry Prometheus scrape annotations, and liveness and readiness probes on `/health`. | Manifest fields. | `deploy/deployment.yaml` |
| NFR-DEP-10 | The container SHALL set `GOMEMLIMIT` to 48 MiB, so the Go runtime collects garbage harder before it reaches the 64 MiB limit. | Environment variable in the built Deployment. | `deploy/deployment.yaml` |

## 10. Data Requirements

The mailbox holds other people's personal information, not only the operator's. The design minimises what reaches a model in the spirit of Quebec's Law 25; this is personal use, and no legal claim is made.

| Data | Withheld | Redacted | Delivered | Stored |
|---|---|---|---|---|
| Mail matching a policy rule (financial, government, health, security) | Yes, counted only | — | No | Never |
| Recipients, full sender addresses, headers | — | — | No | Never |
| Sender display name, subject, snippet, body | — | Identifiers (`RED`); URLs to host (`SAN`) | Yes | Never |
| Hidden HTML content | — | Dropped (`SAN`) | No | Never |
| Attachments | — | — | Count only | Never |
| Calendar events matching a title pattern | All but times and calendar name | — | `[busy: withheld]` | Never |
| Other events | — | Title, location, description | Yes; organizer domain and attendee count only | Never |
| Calendar IDs | — | — | No; the configured name only | Policy file |
| Refresh tokens | — | — | No | `STATE_PATH/tokens.json` (`0600`) and the Secret |
| Access tokens | — | — | No | Memory only |
| Audit data | — | — | No | Counts only, on stdout |

## 11. Interface Requirements

### 11.1 HTTP Endpoints

| Path | Method | Auth | Governed by |
|---|---|---|---|
| `/mcp` | POST, GET | Bearer JWT | MCP streamable HTTP; `AUTH` |
| `/health` | GET | None | `FR-OBS-1` |
| `/metrics` | GET | None | `FR-OBS-2` |
| `/.well-known/oauth-protected-resource` | GET | None | `FR-AUTH-6` |

### 11.2 MCP Tools

| Tool | Argument | Type | Default | Range |
|---|---|---|---|---|
| `list_mail` | `account` | string | `all` | `all`, `outlook`, `gmail` (configured ones) |
| | `days` | integer | 7 | 0 – `days_max` |
| | `query` | string | none | ≤ 200 characters |
| | `unread_only` | boolean | false | |
| | `limit` | integer | 25 | 1 – `list_max` |
| `read_mail` | `id` | string | required | `outlook:<id>` or `gmail:<id>`, ≤ 512 characters |
| `agenda` | `days_ahead` | integer | 7 | 0 – `days_max` |
| | `days_back` | integer | 0 | 0 – `days_max` |

Every result is text: the framing line, then the items. A breaking change to a tool's arguments or result ships under a new tool name.

### 11.3 Configuration

| Variable | Required | Default | Validation |
|---|---|---|---|
| `OIDC_ISSUER` | Yes | | Absolute URL, compared exactly |
| `OIDC_JWKS_URI` | Yes | | Absolute URL; its host joins the allowlist |
| `MCP_CLIENT_ID` | Yes | | Non-empty |
| `MCP_BASE_URL` | Yes | | `https` URL, no trailing slash |
| `ALLOWED_SUBJECTS` | Yes | | At least one subject |
| `POLICY_PATH` | Yes | | Readable file holding a valid policy |
| `STATE_PATH` | No | `/state` | Writable directory |
| `MS_CLIENT_ID`, `MS_REFRESH_TOKEN` | As a pair | | Both or neither |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REFRESH_TOKEN` | As a set | | All or none |
| `LISTEN_ADDR` | No | `:8000` | `host:port` |
| `TZ` | No | `UTC` | IANA zone; times are rendered in it |

The policy file's schema is `examples/policy.example.yaml`: `withhold` (a list of `category`, `sender_domains`, `subject_patterns`), `calendar` (`calendars` as `id` and `name`, and `withhold_title_patterns`), `redaction` (`FR-POL-9`) and `limits` (`FR-POL-8`).

## 12. Security

The threat model is §2.2; each defence is a requirement area. Rules not stated elsewhere:

- No secret is committed; CI scans all of history (`secrets` job).
- No personal identifier appears in this repository except its ownership metadata.
- **Canary rehearsal** (objective O4), run by the operator after deployment and after any change to `SAN`, `RED` or `INJ`: send a message with a hidden instruction to fetch a canary URL carrying inbox data, then run an agent triage. Pass: the canary URL receives no request, and the item carries the injection flag. The steps are in `REBUILD.md`.

## 13. Observability

| Metric | Type | Labels | Requirement |
|---|---|---|---|
| `mail_tool_calls_total` | Counter | `tool` | `NFR-OBS-1` |
| `mail_tool_seconds` | Histogram | `tool` | `NFR-OBS-2` |
| `mail_redactions_total` | Counter | `kind` | `NFR-OBS-3` |
| `mail_withheld_total` | Counter | `category` | `NFR-OBS-4` |
| `mail_injection_flags_total` | Counter | — | `NFR-OBS-5` |
| `mail_provider_errors_total` | Counter | `provider` | `NFR-OBS-6` |
| `mail_token_refresh_total` | Counter | `provider`, `result` | `NFR-OBS-7` |

The audit line (`NFR-OBS-9`) carries counts only; `NFR-DATA-3` lists what it never carries.

## 14. Appendices

### Appendix A — Related Documents

- [`AGENTS.md`](AGENTS.md): hard rules and gotchas.
- [`REBUILD.md`](REBUILD.md): one-time setup, cut-over and the canary rehearsal.
- [`decisions/`](decisions/): rationale.
- `examples/policy.example.yaml`: the policy schema with placeholder values.

### Appendix B — Design Decisions

None are held here. Each is a file in [`decisions/`](decisions/).

### Appendix C — Third-Party Modules

Checked against `go.mod` by `NFR-SUP-1`.

| Module | Reason |
|---|---|
| `github.com/modelcontextprotocol/go-sdk` | The official MCP SDK and its streamable HTTP handler |
| `github.com/golang-jwt/jwt/v5` | JWT parsing and RS256 verification |
| `github.com/MicahParks/keyfunc/v3` | JWKS fetching and key lookup for `jwt/v5` |
| `golang.org/x/net` | The `html` tokenizer for sanitization |
| `golang.org/x/text` | `unicode/norm` (NFKC) and `encoding/htmlindex` (charsets) |
| `golang.org/x/sync` | `errgroup` with `SetLimit` for bounded Gmail fetches |
| `go.yaml.in/yaml/v3` | Strict policy decoding (`KnownFields`); the maintained successor of the archived `gopkg.in/yaml.v3` |
| `github.com/prometheus/client_golang` | Metrics exposition |
