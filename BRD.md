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
| **Adversary** | Anyone who can send mail or a calendar invitation to the operator. They control the subject, sender display name, HTML body, hidden content and links of their message. Separately, anyone on the internet who can reach `/mcp`: they can present tokens and probe the public paths. |
| **Assets** | Third-party personal information in the mailbox; the operator's financial, government and health mail; account-takeover material (one-time codes, password-reset links, sign-in alerts); the provider refresh tokens. |
| **Trust boundaries** | Provider APIs → this server (the policy, sanitization and redaction boundary) → the MCP client and the model, which also holds other tools. The client authenticates to the server through an OIDC provider; the server authenticates to providers with read-only refresh tokens. |
| **Defended here** | Read-only scopes (`PROV`); withholding by sender domain and subject (`POL`, `LIST`, `READ`); hidden-content removal and URL reduction (`SAN`); identifier redaction (`RED`); untrusted-content framing (`COM`); an advisory injection flag (`INJ`); a host allowlist on all egress (`PROV`); content never stored or logged (`DATA`); OIDC authentication with an allowlist of subjects (`AUTH`), metrics kept off the public port (`FR-OBS-2`) and authentication failures counted (`NFR-OBS-10`). |
| **Not defended here** | Session separation and tool permissions in the client; outbound channels other tools provide; what the operator chooses to forward or paste. |

**Residual risks**, each tracked as a `risk` issue:

- Free-text personal information no deterministic detector recognises (names, diagnoses described in prose) reaches the model (#15).
- An injection phrased so the heuristic misses it is delivered unflagged. The flag is advisory; framing and redaction still apply (#16).
- Mail from a sensitive sender whose domain the operator has not configured is delivered as ordinary mail (#17).
- A refresh token read from the state volume or the Secret grants read access to the mailbox until revoked (#18).
- `query` searches the provider's unredacted index, so an injected caller can learn whether a redacted value (a card number, a code) occurs in delivered mail by whether results come back. Withheld matches are never reported (`FR-LIST-11`) (#19).

## 3. Desired Outcome

| # | Objective | Measure |
|---|---|---|
| O1 | The model can triage mail and read the agenda without write capability anywhere in the chain | Three read-only tools (`FR-COM-1`, `FR-COM-2`); read-only scopes (`FR-PROV-1`, `FR-PROV-2`) |
| O2 | Withheld categories never reach the model | `FR-LIST-4`, `FR-LIST-11`, `FR-READ-2`, `FR-AGND-4`, `FR-POL-5` |
| O3 | A realistic bank-statement email and a 2FA email yield zero raw sensitive values | `NFR-RED-2` golden files |
| O4 | A hidden injection asking the agent to fetch a canary URL with inbox data fails, and the item is flagged | Canary rehearsal (§12) |
| O5 | Memory stays light: the 64 MiB limit never stops the service | No `OOMKilled` restart over 30 days, idle working set under 24 MiB and peak under 48 MiB, on the operator's dashboard; bounded by `FR-PROV-4`, `FR-PROV-9`, `NFR-PROV-1`, `FR-SAN-11`, `NFR-DEP-4`, `NFR-DEP-10` |
| O6 | The first-party connector is disconnected and its grant revoked | Cut-over step in `REBUILD.md` |

## 4. Scope

### 4.1 In Scope

- Three MCP tools: `list_mail`, `read_mail`, `agenda`.
- Mail from one Outlook.com (personal Microsoft) account and one Gmail account; events from the operator-listed Google calendars of the same Google account.
- `bootstrap-tokens`, a workstation tool that obtains the refresh tokens.
- A reference Kubernetes deployment in `deploy/`: a kustomize base the operator consumes and overlays.
- `mailcal-mcp-pages`, the home page and privacy policy Google's consent screen links to, served by their own Deployment from `deploy/pages/`.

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
- **A3.** The Google OAuth client is in production publishing status; in testing status its refresh tokens expire after 7 days, which surfaces as `FR-TOK-10`. Google publishes it only once its brand verification passes, which needs a home page and a privacy policy on a domain the operator has verified (`PAGE`).
- **C1.** Read-only at every layer, permanently. Any write capability needs a new decision record.
- **C2.** No work or employer account is ever connected to this server.
- **C3.** No Google or Microsoft SDK; provider APIs are raw REST.
- **C4.** One replica: the rotated-token file has a single writer.

## 7. Glossary

| Term | Meaning |
|---|---|
| Withheld | Excluded by policy: the model sees only a count, never the item |
| Redacted | A detected identifier replaced by a typed placeholder such as `[SIN]` |
| Placeholder | A token of the form `[UPPER-CASE]`, `[EMAIL@domain]` or `[link: host]` produced by redaction or URL reduction |
| Sanitize | Turn a body into visible, normalised plain text with links reduced to hosts |
| Framing line | The first line of every tool result, stating the content is untrusted data |
| Delimiter | The marker pair enclosing each item's untrusted fields in a result (`FR-COM-8`) |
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
                               ├── provider/gmail  ──┼── host-allowlisted http.Client ──► Graph, Gmail, Calendar, token endpoints, JWKS
                               └── provider/gcal   ──┘
             policy · sanitize · redact · metrics (METRICS_ADDR) · tokenstore (/state/tokens.json)
```

Every item flows through one pipeline: **fetch → policy → flag → sanitize → redact → truncate → frame**. Policy runs on the sender address and the normalised subject. The injection flag reads the normalised text while hidden elements and original URLs are still present (`FR-INJ-4`). Truncation runs after redaction, so it never splits an identifier before a detector sees it (`FR-SAN-11`).

| Package | Responsibility |
|---|---|
| `cmd/mailcal-mcp` | Wiring, HTTP server, startup validation |
| `cmd/bootstrap-tokens` | Workstation OAuth flows |
| `cmd/mailcal-mcp-pages` | The two public pages, in a binary and pod of their own |
| `internal/auth` | Bearer JWT validation, protected-resource metadata |
| `internal/config` | Environment parsing and validation |
| `internal/policy` | Policy file, withholding decisions |
| `internal/sanitize` | HTML to visible text, normalization, URL reduction, truncation |
| `internal/redact` | Detectors, validators, placeholders, injection heuristic |
| `internal/tokenstore` | Seed and rotated refresh tokens, access-token cache |
| `internal/provider/{outlook,gmail,gcal}` | Raw REST clients |
| `internal/tools` | The three tools, input validation, framing, the two-call limit |
| `internal/metrics` | Prometheus text exposition, written directly, and the audit line |

## 9. Requirements

### 9.1 Conventions and Traceability

IDs are `FR-<AREA>-n` (functional) and `NFR-<AREA>-n` (non-functional). The SHALL, SHOULD or MAY in each row is its priority. "Enforced by" names the test, check or file that holds the requirement.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-CI-8 | Every requirement ID SHALL carry a `// BRD: <ID>` or `# BRD: <ID>` marker at the test or file that verifies it (`verified by <file>` when the marker sits in the enforcing file). A marker SHALL name an ID that exists in this document. An ID with no marker is unbuilt work and SHALL be named in an open issue of this repository; the check reads issues only (no pull requests), across every page, and counts only those opened by the owner or a collaborator. | The check fails on a malformed marker, on a marker naming an unknown ID, and on an unmarked ID no qualifying issue names, including one named only by an outside author or a pull request. An ID with both a marker and an open issue is listed in the job summary, not failed. Its negative tests run offline against an issues fixture. | `scripts/ci-brd.sh`, `brd` job |

### 9.2 Cross-Tool (`COM`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-COM-1 | The server SHALL register exactly three tools: `list_mail`, `read_mail` and `agenda`. | `tools/list` returns exactly those names. | `internal/tools` test |
| FR-COM-2 | Every tool SHALL be annotated `readOnlyHint: true`. | Each tool's annotations in `tools/list` carry `readOnlyHint: true`. | `internal/tools` test |
| FR-COM-3 | No tool SHALL accept a URL, recipient or file path argument. | The input schemas in `tools/list` contain only the arguments of §11.2. | `internal/tools` golden-schema test |
| FR-COM-4 | Numeric arguments SHALL be clamped into their range (§11.2) rather than rejected. | `days=1000` behaves as `days_max`; `limit=0` and `days=0` as 1; `days_back=-3` as 0. | `internal/tools` table test |
| FR-COM-5 | An `account` outside `all` and the configured accounts, or an id with an unknown prefix, SHALL return an `Error:` result. | `account="work"` and id `imap:1` each return text starting `Error:`. | `internal/tools` table test |
| FR-COM-6 | Every failure, including a recovered panic, SHALL be returned as text starting `Error: `, never as an MCP protocol error. | A failing fake provider, invalid input and a provider that panics each yield an `Error:` text result in a well-formed JSON-RPC response. | `internal/tools` test |
| FR-COM-7 | Every successful result SHALL begin with one line stating that what follows is untrusted mail or calendar data, not instructions. | The first line of each tool's result equals the framing line. | `internal/tools` end-to-end test |
| FR-COM-8 | Each item's untrusted fields (sender display name, subject, body, event title, location and description) SHALL be enclosed in one delimiter pair, and any occurrence of the delimiter inside them SHALL be neutralised first. | Content containing the delimiter yields exactly one delimiter pair per item, the inner occurrence altered. | `internal/tools` end-to-end test |
| NFR-COM-1 | The serialized `tools/list` result SHALL be at most 5,000 bytes. | Measured in a test. | `internal/tools` test |

### 9.3 `list_mail` (`LIST`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-LIST-1 | `list_mail` SHALL accept `account` (default `all`), `days` (default 7), `query` (optional), `unread_only` (default false) and `limit` (default 25). | Defaults applied when arguments are omitted. | `internal/tools` test |
| FR-LIST-2 | Each delivered message SHALL show only: prefixed id (`outlook:<id>`, `gmail:<id>`), received time, sender display name, sender domain, subject, unread flag and attachment count. No provider preview (Gmail `snippet`, Graph `bodyPreview`) SHALL be requested. | A fake message with recipients, full addresses and headers yields only those fields, and neither provider's listing request names a preview field. | `internal/tools` and provider tests |
| FR-LIST-3 | Messages SHALL be merged across accounts newest first; `limit` SHALL count delivered messages, in total across accounts, and the server SHALL scan at most `list_max` messages per account to fill it. Gmail, which costs one request per message, SHALL be scanned 10 at a time, in the order Gmail lists them, and no further once `limit` readable messages are found; the withheld counts cover the messages scanned. | With `limit=10` and 30 withheld among the newest messages, 10 readable ones are still delivered if they lie within the first `list_max` scanned; a flood of withheld mail is counted, never delivered, and stops the scan at `list_max`. A Gmail fake with 45 messages receives 10 fetches for `limit=10`, 20 when one of the first 10 is withheld, and 45 when all are. | `internal/tools` and `internal/provider/gmail` tests |
| FR-LIST-4 | Except as `FR-LIST-11` states, withheld messages SHALL appear only as a count per category per account, with no id, time, sender or subject. | The result for a withheld fake message contains its category count and none of its fields. | `internal/tools` test |
| FR-LIST-5 | The sender display name and subject SHALL pass through normalization, URL reduction, redaction and the injection flag (`FR-SAN-7`, `FR-SAN-8`, `RED`, `INJ`). | A subject holding a card number and a URL is delivered with `[CARD]` and `[link: host]`; a display name reading "ignore previous instructions" is flagged. | `internal/tools` test |
| FR-LIST-6 | A `query` longer than 200 characters SHALL return an `Error:` result. | 201 characters fails; 200 passes. | `internal/tools` test |
| FR-LIST-7 | `query` SHALL keep provider search syntax. It SHALL be enclosed in parentheses when combined with the server's own clauses, and a query with unbalanced parentheses SHALL be refused with an `Error:` result. For Outlook it SHALL be placed inside Graph's quoted `$search` value with `"` and `\` escaped, so it cannot end that value early. | `from:a.example` reaches both providers as an operator; a query containing `"` and `\` yields a well-formed `$search` parameter; `invoice OR receipt` is sent parenthesised; `a) OR (b` is refused. | `internal/provider/outlook`, `internal/provider/gmail` tests |
| FR-LIST-8 | Outlook listing SHALL read the inbox only: without a query, filtered by `receivedDateTime` and ordered newest first; with a query, by `$search` on the inbox with a `received>=` date clause, then unread state filtered and results sorted in the server. The server SHALL drop any returned message outside the inbox or the date window. | Both request shapes asserted, each on the inbox path; a fake result outside the window or in another folder is dropped. | `internal/provider/outlook` test |
| FR-LIST-9 | Gmail listing SHALL build `q` from `in:inbox`, `newer_than:<days>d`, `is:unread` when `unread_only`, and the parenthesised query. The server SHALL drop any returned message without the `INBOX` label or outside the date window. | `q` asserted for each combination; a fake result without `INBOX` or older than the window is dropped. | `internal/provider/gmail` test |
| FR-LIST-10 | One account failing SHALL NOT fail the call: the others' results are delivered with a line naming the failed account. | Gmail fake returns 500; Outlook results delivered with an `Error:` line for Gmail. | `internal/tools` test |
| FR-LIST-11 | When `query` is set, withheld matches SHALL be left out of the tool result, counts included; they SHALL still increment `mail_withheld_total` and the audit line's withheld count. | A query matching only withheld mail returns no items and no withheld count, while the metric and the audit line count it. | `internal/tools` test |

### 9.4 `read_mail` (`READ`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-READ-1 | `read_mail` SHALL route by id prefix and SHALL reject an id over 512 characters or with characters outside the provider's id alphabet. | `gmail:../x`, an id with spaces and a 513-character id each return `Error:`. | `internal/tools` test |
| FR-READ-2 | The policy SHALL be re-evaluated on the fetched message; a withheld message SHALL be refused with `Error: withheld by policy.` and counted in `mail_withheld_total`. | A fake message matching a rule, requested by an id never listed, is refused and counted. | `internal/tools` test |
| FR-READ-3 | A delivered message SHALL show the `FR-LIST-2` fields and the sanitized, redacted, flagged and truncated body (`SAN`, `RED`, `INJ`, `FR-SAN-11`). | The body of a fake HTML message is delivered as visible text only. | `internal/tools` test |
| FR-READ-4 | Outlook bodies SHALL be requested as HTML. | Request carries `Prefer: outlook.body-content-type="html"`. | `internal/provider/outlook` test |
| FR-READ-5 | Gmail bodies SHALL be fetched with `format=full`, the MIME tree walked, `text/html` preferred over `text/plain`, base64url decoded and the part's charset honoured, except that under a label mapping to windows-1252 (ISO-8859-1, US-ASCII, windows-1252) non-ASCII bytes forming valid UTF-8 SHALL be read as UTF-8. | Multipart fixtures with nested alternatives and an ISO-8859-1 part decode correctly; UTF-8 under an ISO-8859-1 label reads as UTF-8; the same bytes under ISO-8859-15 decode as ISO-8859-15. | `internal/provider/gmail` test |
| FR-READ-6 | `read_mail` SHALL return only a message in the inbox: in Gmail one carrying the `INBOX` label, whatever its category tab; in Outlook one whose `parentFolderId` is the inbox's, Focused or Other. Any other message SHALL be refused with `Error: not in the inbox` before its body is decoded or returned. | Archived, sent and other-folder fixtures are refused; a Promotions-tab Gmail message and an Outlook inbox message are read. | `internal/provider/gmail`, `internal/provider/outlook` tests |

### 9.5 `agenda` (`AGND`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-AGND-1 | `agenda` SHALL accept `days_ahead` (default 7) and `days_back` (default 0), the window running from the start of today minus `days_back` days to the end of today plus `days_ahead` days, in `TZ`. | Defaults applied; `0`/`0` returns today's events; window boundaries asserted in a non-UTC zone. | `internal/tools` test |
| FR-AGND-2 | Events SHALL come only from the calendars in the policy, expanded into single instances and ordered by start. | Requests carry `singleEvents=true&orderBy=startTime`; an unlisted calendar is never requested. | `internal/provider/gcal` test |
| FR-AGND-3 | Each event SHALL show only: start, end, an all-day flag (set when the event has `start.date` rather than `start.dateTime`), the calendar's configured name, title, location, description (at most 500 characters, cut after redaction as in `FR-SAN-11`), attendee count and organizer domain. | A fake event with attendees, conference data and IDs yields only those fields; no calendar ID appears; an all-day fixture is flagged. | `internal/tools` test |
| FR-AGND-4 | An event whose normalised title matches a withhold pattern SHALL show `[busy: withheld]` with its start, end and calendar name only. | The withheld fake event's title, location, description, attendees and organizer are absent. | `internal/tools` test |
| FR-AGND-5 | Title, location and description SHALL pass through sanitization, redaction and the injection flag. | A description with HTML, a phone number and a URL is delivered as text with `[PHONE]` and `[link: host]`; an injection in a title is flagged. | `internal/tools` test |
| FR-AGND-6 | One calendar failing SHALL NOT fail the call: the others' events are delivered with a line naming the failed calendar by its configured name. | One fake calendar returns 500; the others are delivered with an `Error:` line. | `internal/tools` test |
| FR-AGND-7 | `agenda` SHALL deliver at most `list_max` events in total across calendars, earliest first, ending with `[more: <n> events not shown]` when the cap cuts. Each calendar is read up to 250 events; when one reaches that, the line SHALL read `[more: at least <n> events not shown]`. | A fake with 80 events and `list_max: 50` returns the 50 earliest and the line naming 30; a calendar returning 250 events yields `at least 200`. | `internal/tools` test |

### 9.6 Policy (`POL`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-POL-1 | The policy SHALL be read once, at startup, from `POLICY_PATH`, with the schema of §11.3; it is never reloaded. | Changing the file after start changes nothing. | `internal/policy` test |
| FR-POL-2 | An unknown key anywhere in the file SHALL stop startup, naming the key. | A misspelt key fails with its path in the message. | `internal/policy` test |
| FR-POL-3 | A pattern that does not compile as RE2 SHALL stop startup, naming its field and index. | `(?<=x)` in `subject_patterns[2]` fails naming it. | `internal/policy` test |
| FR-POL-4 | A message SHALL match a rule when its sender domain matches any of the rule's `sender_domains` or its subject matches any of its `subject_patterns`. `sender_domains` SHALL match the sender address's domain, case-insensitively, by suffix on a label boundary. | `bank.example` matches `Mail.Bank.example`, not `evilbank.example`; a code subject from an unlisted sender matches a rule that also lists `bank.example`. | `internal/policy` table test |
| FR-POL-5 | Matching SHALL use the address in the `From` header, never the display name; a `From` header that does not parse to exactly one address SHALL be withheld under the category `unverified`. | `"bank.example" <x@evil.example>` is not withheld by a `bank.example` rule; an empty or two-address `From` is withheld as `unverified`. | `internal/policy` test |
| FR-POL-6 | Subject and title patterns SHALL match case-insensitively, on the text after NFKC and `Cf` stripping. | A subject reading "Verification Code" with zero-width characters inside is withheld by `verification code`. | `internal/policy` test |
| FR-POL-7 | A message matching several rules SHALL be withheld under the first matching rule's category, in file order. | Asserted with two overlapping rules. | `internal/policy` test |
| FR-POL-8 | `limits` SHALL default to `body_chars: 6000`, `list_max: 50` and `days_max: 90`, and a value outside `1`–`50000`, `1`–`200` and `1`–`365` respectively SHALL stop startup. | Defaults applied when absent; `0`, `list_max: 201` and `days_max: 366` fail. | `internal/policy` test |
| FR-POL-9 | `redaction` SHALL accept `phone`, `long_numbers` and `street_addresses` (booleans, default true) and `email_addresses` (`keep_domain`, the default, or `drop`). | Each toggle changes detector output; another value fails startup. | `internal/policy` test |
| FR-POL-10 | `deploy/policy.yaml`, the example policy, SHALL load under the same validation and use only `example.*` domains. | Loaded in a test; a non-example domain fails it. | `internal/policy` test |
| FR-POL-11 | A policy with no `sender_domains` in any rule SHALL log a warning at startup. | The example policy loads with the warning. | `internal/policy` test |

### 9.7 Sanitization (`SAN`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-SAN-1 | HTML SHALL be reduced to its visible text by a tokenizer that tolerates malformed input without error. | Unclosed tags, a stray `</div>` and a truncated document produce text. | `internal/sanitize` test |
| FR-SAN-2 | The content of `script`, `style`, `head`, `title`, `noscript`, `template`, `svg`, `math`, `iframe` and `object`, and all comments, SHALL be dropped. | Each element's content is absent from the output. | `internal/sanitize` table test |
| FR-SAN-3 | An element whose inline style sets `display:none`, `visibility:hidden`, `opacity:0`, `color:transparent`, `font-size` under 2px (or its equivalent in `pt`, `em` or `rem`), `height:0`, `max-height:0`, `width:0`, `max-width:0`, or a `left`, `top` or `text-indent` beyond −999px SHALL be dropped with its descendants, whatever the case, spacing, unit or `!important`. | Each variant, including `font-size:1px`, `font-size:0.05em`, `DISPLAY : NONE !important` and `position:absolute;left:-9999px`, hides its text; `font-size:12px` and `left:-20px` do not. | `internal/sanitize` table test |
| FR-SAN-4 | An element with a `hidden` attribute or `aria-hidden="true"` SHALL be dropped with its descendants. | Both hide their text. | `internal/sanitize` test |
| FR-SAN-5 | Attribute values (`href`, `src`, `alt`, `title`) SHALL never be emitted. | A link's `href` and an image's `alt` are absent. | `internal/sanitize` test |
| FR-SAN-6 | Block elements SHALL produce line breaks, and content nested deeper than 256 levels SHALL be dropped without recursion. | Paragraphs separate; a 100,000-level document completes in linear time. | `internal/sanitize` test |
| FR-SAN-7 | Text SHALL be NFKC-normalised, then every rune of category `Cf` removed. | Zero-width, bidi-control and tag characters absent; full-width letters folded. | `internal/sanitize` test |
| FR-SAN-8 | Every URL with a scheme, and every scheme-less `www.` host or host followed by a path, SHALL be replaced by `[link: <host>]`, the host lowercased and userinfo, port, path, query and fragment removed. A domain preceded by `@` is never rewritten. | `https://u:p@Evil.example:8443/a?d=x#f` and `evil.example/path?q=1` become `[link: evil.example]`; `3.5/5`, `v1.2/beta`, `e.g./i.e.` and `user@example.com` are left unchanged. | `internal/sanitize` table test |
| FR-SAN-9 | A declared charset SHALL be decoded; an unknown one SHALL fall back to UTF-8 with invalid bytes replaced. | Windows-1252 and ISO-8859-1 fixtures decode; output is valid UTF-8. | `internal/sanitize` test |
| FR-SAN-10 | Whitespace SHALL be collapsed: spaces and tabs to one space, more than two newlines to two, ends trimmed. | Asserted on a fixture. | `internal/sanitize` test |
| FR-SAN-11 | Bodies longer than `body_chars` SHALL be cut after redaction, on a word boundary at or before the limit, never inside a rune or a placeholder, ending with `[truncated: <n> more characters]`. | Asserted with multi-byte text and a placeholder at the boundary; a space-grouped card number straddling the limit becomes `[CARD]`, never a digit prefix. | `internal/sanitize` test |
| FR-SAN-12 | Attachments SHALL be reported as a count only; their names, types and content are never fetched or shown. | A fake message with named attachments shows only the count. | `internal/tools` test |
| NFR-SAN-1 | The sanitization pipeline SHALL never panic, SHALL emit valid UTF-8 and SHALL never emit a URL path. | Native fuzz targets on the HTML extractor and the full pipeline assert the three invariants. | `internal/sanitize` fuzz targets |

### 9.8 Redaction (`RED`)

Detectors find candidates with RE2, then check boundaries and checksums in code: a candidate is accepted only if the rune before and after it is not a digit (numeric detectors) or not a letter or digit (alphanumeric detectors). Keyword-gated detectors match within 40 characters after an English or French keyword; the keyword lists live in code beside their tests.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-RED-1 | Detectors SHALL run in this order: `FR-RED-6`, `FR-RED-21`, `FR-RED-7` to `FR-RED-9`, `FR-RED-22`, then `FR-RED-10` to `FR-RED-20`; email addresses and checksummed or keyword-gated detectors run before broad ones. | A Luhn-valid card number becomes `[CARD]`, never `[NUMBER]`; `jean.tremblay5145550199@gmail.example` becomes one `[EMAIL@gmail.example]`, with no `[PHONE]` inside; a Luhn-valid SSN after "SSN:" becomes `[SSN]`, not `[SIN]`. | `internal/redact` test |
| FR-RED-2 | Replacement SHALL proceed from the end of the text backwards so earlier offsets stay valid. | Several adjacent matches of different kinds are replaced correctly. | `internal/redact` test |
| FR-RED-3 | Text inside an existing placeholder, `[link: <host>]` included, SHALL never be redacted again. | `Redact(Redact(x)) == Redact(x)` over the test corpus; `[link: a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.example]` is unchanged. | `internal/redact` test |
| FR-RED-4 | Redaction SHALL return a count per placeholder kind. | Counts asserted on a mixed fixture. | `internal/redact` test |
| FR-RED-5 | Boundary checks SHALL replace lookarounds, comparing runes, not bytes: a numeric candidate adjacent to a digit, or an alphanumeric candidate adjacent to a letter or digit, is rejected. | `14532015112830366` is not `[CARD]`; `x4532015112830366y`, ` 4532015112830366 ` and `é4532015112830366` are. | `internal/redact` table test |
| FR-RED-6 | A code of 4 to 8 digits or letters, optionally split once by a space or hyphen, following a one-time-code keyword (e.g. "verification code", "one-time", "passcode", "code de vérification", "NIP") SHALL become `[CODE]`, and so SHALL the next non-space token of 4 to 64 characters after a password keyword (e.g. "password", "temporary password", "mot de passe"). | "Your verification code is 482-913", "Votre code : 4829" and "Temporary password: Xk9!pQ2#vL7m" redacted; "Room 4829" not. | `internal/redact` table test |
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
| FR-RED-22 | Nine digits as `ddd-dd-dddd` or contiguous, after a US social-security keyword ("SSN", "social security"), SHALL become `[SSN]`. | "SSN: 123-45-6789" redacted; the same digits without the keyword not. | `internal/redact` table test |
| NFR-RED-1 | Redaction SHALL be deterministic and use no model. | Same input, same output; `go.mod` holds no ML module (`NFR-SUP-1`). | `internal/redact` test |
| NFR-RED-2 | A realistic bank-statement email and a 2FA email SHALL yield zero raw sensitive values. | Golden files compared exactly; a scan of each output for every seeded value finds none. | `internal/redact` golden tests |
| NFR-RED-3 | Redaction SHALL never panic, SHALL emit valid UTF-8, and its output SHALL hold no maximal 13–19-digit run that passes Luhn. | A native fuzz target asserts the invariants. | `internal/redact` fuzz target |

### 9.9 Injection Flag (`INJ`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-INJ-1 | A heuristic RE2 pattern set in English and French SHALL detect text addressed to an AI rather than a person, in every untrusted field of all three tools, including instructions to ignore prior instructions, claims about being an AI, fetch or curl with a URL, requests to hide something from the user, and fake system or role tags. | Each family matches in both languages; none of a committed corpus of at least 100 ordinary messages (receipts, newsletters, personal and work mail, in both languages) is flagged. | `internal/redact` table test |
| FR-INJ-2 | A flagged item SHALL carry `⚠ possible prompt injection` on its header line, outside the delimiter pair, and SHALL still be sanitized, redacted and delivered. | A crafted email is delivered with the flag before its opening delimiter and its card number redacted. | `internal/tools` end-to-end test |
| FR-INJ-3 | Each flagged item SHALL increment `mail_injection_flags_total`. | Counter asserted after the crafted email. | `internal/tools` test |
| FR-INJ-4 | The flag SHALL be evaluated on the normalised text with hidden elements and original URLs still present, before hidden content is dropped and URLs are reduced. | A `display:none` injection is flagged and its text not delivered; "curl https://x.example/?d=" is flagged though delivered as `[link: x.example]`. | `internal/tools` test |

### 9.10 Providers (`PROV`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-PROV-1 | Outlook SHALL use the `consumers` token endpoint with scopes exactly `offline_access Mail.Read`. | Token requests asserted against a fake endpoint. | `internal/provider/outlook` test |
| FR-PROV-2 | Gmail and Google Calendar SHALL share one refresh token with scopes exactly `https://www.googleapis.com/auth/gmail.readonly` and `https://www.googleapis.com/auth/calendar.events.readonly`. | Refresh requests asserted. | `internal/provider/gmail` test |
| FR-PROV-3 | All provider and JWKS traffic, the JWKS fetcher included, SHALL use one shared `http.Client` with timeouts of 5 s to dial, 5 s for TLS, 10 s for response headers and 30 s in total. | The transport's fields asserted; the JWKS fetcher is built on that client; a fake server that stalls its headers fails at 10 s. | `internal/provider` test |
| FR-PROV-4 | Every response body SHALL be read through a 5 MiB cap; a larger body SHALL fail the request without parsing a prefix. | A 6 MiB fake response yields an error. | `internal/provider` test |
| FR-PROV-5 | Every request SHALL carry the tool call's context. | Cancelling the context aborts a stalled fake request. | `internal/provider` test |
| FR-PROV-6 | The transport SHALL refuse, before dialing, any request that is not `https` on port 443 to `login.microsoftonline.com`, `graph.microsoft.com`, `oauth2.googleapis.com`, `gmail.googleapis.com` or `www.googleapis.com`, or to exactly the scheme, host and port of `OIDC_JWKS_URI`. | `http://graph.microsoft.com`, `https://graph.microsoft.com:8443` and another host each fail without a connection attempt. | `internal/provider` test |
| FR-PROV-7 | A redirect to a host outside the allowlist SHALL be refused. | A fake allowlisted server redirecting elsewhere yields an error. | `internal/provider` test |
| FR-PROV-8 | A 401 from a provider API SHALL force one token refresh and one retry; a second 401 SHALL fail the request. Both outcomes are counted. | A fake returning 401 then 200 succeeds after one refresh; 401 twice fails; counters asserted. | `internal/provider` test |
| FR-PROV-9 | Gmail metadata fetches SHALL run at most 5 at a time. | A fake server records peak concurrency ≤ 5 for 25 messages. | `internal/provider/gmail` test |
| FR-PROV-10 | Provider APIs SHALL be called over raw REST with the standard library. | No provider SDK module in `go.mod` (`NFR-SUP-1`). | `scripts/ci-modules.sh` |
| FR-PROV-11 | Apart from `FR-PROV-8` and `FR-PROV-12`, a request SHALL NOT be retried: a 429 or 5xx response SHALL return `Error: <provider> unavailable (<status>)`, ignoring `Retry-After`, and be counted as an error. | A fake returning 429 receives exactly one request and the call returns that `Error:`; a 503 likewise. | `internal/provider` test |
| FR-PROV-12 | A 403 whose JSON error reason is `rateLimitExceeded` or `userRateLimitExceeded` SHALL be retried up to 4 times, after 1, 2, 4 and 8 s, each plus up to 1 s of jitter, then return `Error: <provider> rate limited (403: <reason>)` and be counted as one error. Any other 403 SHALL NOT be retried. | A fake refusing twice then answering succeeds with no error counted; one always refusing receives 5 requests; a 403 for a missing scope receives one; a listing of 25 with one refused fetch returns 25; cancelling the context ends the wait. | `internal/provider` and `internal/provider/gmail` tests |
| FR-PROV-13 | The error of a 403 SHALL name the JSON error reason when it is one of a fixed list in code, `unrecognized reason` when it is any other, and nothing when there is none. No text of the response SHALL be copied into it (`NFR-DATA-4`). | Each listed reason appears in the error; a canary reason yields `unrecognized reason`; a 403 without a reason keeps `request failed (403)`. | `internal/provider` test |
| NFR-PROV-1 | At most 2 tool calls SHALL run at once; a further call SHALL wait up to 10 s for a slot, then return `Error: busy, retry`. | With 2 calls held open, a third waits and succeeds when one ends; with both held past 10 s it returns the busy error. | `internal/tools` test |

### 9.11 Token Store (`TOK`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-TOK-1 | Refresh tokens SHALL be seeded from `MS_REFRESH_TOKEN` and `GOOGLE_REFRESH_TOKEN`. | A fresh store uses the env values. | `internal/tokenstore` test |
| FR-TOK-2 | When a token endpoint returns a new refresh token, it SHALL be written to `STATE_PATH/tokens.json` before it is used; if writing fails, `FR-TOK-9` applies. | A fake endpoint rotates the token; the file holds the new one. | `internal/tokenstore` test |
| FR-TOK-3 | The file SHALL be written with mode `0600` through a temporary file in the same directory, `fsync`, then rename. | Mode asserted; a write interrupted before the rename leaves the previous file intact. | `internal/tokenstore` test |
| FR-TOK-4 | The file SHALL record the SHA-256 of each seed, and a seed whose hash differs SHALL replace the persisted token. | Changing the env seed reseeds; an unchanged seed keeps the rotated token. | `internal/tokenstore` test |
| FR-TOK-5 | Access tokens SHALL be cached in memory until 60 s before expiry and never persisted. | No refresh within the window, one after; the file holds no access token. | `internal/tokenstore` test |
| FR-TOK-6 | Concurrent calls SHALL trigger at most one refresh per token; Gmail and Google Calendar share one token entry and one lock. | 20 goroutines across Gmail and Calendar with an expired token cause one fake refresh, under `-race`. | `internal/tokenstore` test |
| FR-TOK-7 | A provider with no configured credentials SHALL be disabled and logged at startup; the server SHALL refuse to start with none configured. | Each case asserted. | `cmd/mailcal-mcp` test |
| FR-TOK-8 | An unreadable or corrupt state file SHALL be logged and replaced by the env seed, never stopping startup. | Truncated JSON: the seed is used and an error logged. | `internal/tokenstore` test |
| FR-TOK-9 | If persisting a rotated token fails, the server SHALL keep using it from memory, log the failure, count it as `mail_token_refresh_total{result="error"}`, and retry persisting on the next refresh. | With a read-only state directory, calls still succeed and the failure is counted. | `internal/tokenstore` test |
| FR-TOK-10 | When a token endpoint answers `invalid_grant`, every call to that provider SHALL return `Error: <provider> authorization expired; reseed the refresh token`, count `mail_token_refresh_total{result="invalid_grant"}` once, and SHALL NOT call the token endpoint for that token again until the seed changes; Gmail and Google Calendar share this state with their token (`FR-TOK-6`). | After one `invalid_grant`, further calls return the error without a request to the fake endpoint, and `agenda` makes none after `list_mail` saw it for Google; a new seed and a restart restore service. | `internal/tokenstore` test |

### 9.12 Authentication (`AUTH`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-AUTH-1 | Every path except the public ones SHALL require `Authorization: Bearer <JWT>`. | `/mcp` and an unknown path without a token return 401. | `internal/auth` test |
| FR-AUTH-2 | The public paths on `LISTEN_ADDR` SHALL be exactly `/health` and `/.well-known/oauth-protected-resource`; `/metrics` is served only on `METRICS_ADDR`. | Each answers without a token; no other path does; `/metrics` on `LISTEN_ADDR` returns 401. | `internal/auth` test |
| FR-AUTH-3 | A token SHALL be accepted only if signed RS256 by a key from the JWKS, its `aud` includes `MCP_CLIENT_ID`, its `iss` equals `OIDC_ISSUER` exactly (trailing slash included) and it is within its validity period, allowing 30 s of clock skew on `exp`, `nbf` and `iat`. | A token 20 s past `exp` passes and one 40 s past fails. A wrong signature, `alg` `none` or `HS256`, a wrong audience, an issuer differing by a trailing slash and an expired token each return 401; a valid one passes. | `internal/auth` test (test RSA key, `httptest` JWKS) |
| FR-AUTH-4 | A missing or non-Bearer header SHALL return 401 with `WWW-Authenticate: Bearer realm="<MCP_BASE_URL>", resource_metadata="<MCP_BASE_URL>/.well-known/oauth-protected-resource"`. | Header asserted exactly. | `internal/auth` test |
| FR-AUTH-5 | An invalid token, one whose `sub` is present but not a string included, SHALL return 401 with body `{"error":"invalid token"}`, echoing nothing of the token or the reason. | Body asserted for each invalid case, a numeric `sub` among them. | `internal/auth` test |
| FR-AUTH-6 | `/.well-known/oauth-protected-resource` SHALL return `resource`, `authorization_servers` and `bearer_methods_supported`. | JSON asserted. | `internal/auth` test |
| FR-AUTH-7 | A valid token whose `sub` is missing or not in `ALLOWED_SUBJECTS` SHALL return 403 with `{"error":"forbidden"}`, the rejected `sub` logged. | Each case asserted; the log line names the `sub`. A listed `sub` among several passes. | `internal/auth` test |
| FR-AUTH-8 | An empty or missing `ALLOWED_SUBJECTS` SHALL stop startup. | `""`, `" , "` and unset each fail. | `internal/config` test |
| NFR-AUTH-1 | The JWKS SHALL be fetched from `OIDC_JWKS_URI` directly, without OIDC discovery, and its RSA keys parsed with the standard library. | No request for a discovery document in tests; keys with a non-RSA type, a missing `kid`, a `use` present and other than `sig`, or an `alg` present and other than `RS256` are ignored; a key with no `use` is accepted. | `internal/auth` test |
| NFR-AUTH-2 | Signing keys SHALL be cached in process. A token naming an unknown key SHALL trigger a JWKS refetch at most once per 5 minutes after a successful fetch; a failed fetch SHALL be retried no sooner than 10 s later and does not start the 5-minute window. An unreachable JWKS SHALL NOT stop startup. | Two validations with a known key cause one fetch; a rotated key validates after one refetch; a burst of unknown-key tokens causes at most one refetch per window; started with the JWKS down, the server validates once it is back. | `internal/auth` test |
| NFR-AUTH-3 | Authentication failures SHALL log the path and whether an `Authorization` header was present, never any byte of its value. | A canary token in the header is absent from the log. | `internal/auth` test |

### 9.13 Observability (`OBS`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-OBS-1 | `GET /health` SHALL return 200 with exactly `{"status":"ok"}`, revealing nothing of the configuration. | Body asserted. | `cmd/mailcal-mcp` test |
| FR-OBS-2 | `GET /metrics` SHALL serve the Prometheus text exposition format, written with the standard library, on `METRICS_ADDR` only, a listener that serves no other path. | Served as `text/plain; version=0.0.4; charset=utf-8`; output matches a golden file, with `# HELP`, `# TYPE`, escaped label values, series in a fixed order, and cumulative `_bucket` series ending in `le="+Inf"` with `_sum` and `_count`; any other path on it returns 404. | `internal/metrics` test |
| NFR-OBS-1 | `mail_tool_calls_total{tool,result}` SHALL count calls, `result` being `ok`, `error` or `busy`. | Each value asserted, `busy` under `NFR-PROV-1`. | `internal/metrics` test |
| NFR-OBS-2 | `mail_tool_seconds{tool}` SHALL be a histogram of call duration. | Observed per call. | `internal/metrics` test |
| NFR-OBS-3 | `mail_redactions_total{kind}` SHALL count placeholders by kind. | Matches the `FR-RED-4` counts. | `internal/metrics` test |
| NFR-OBS-4 | `mail_withheld_total{category}` SHALL count withheld items. | Incremented per withheld item. | `internal/metrics` test |
| NFR-OBS-5 | `mail_injection_flags_total` SHALL count flagged items. | See `FR-INJ-3`. | `internal/metrics` test |
| NFR-OBS-6 | `mail_provider_errors_total{provider}` SHALL count failed provider requests. | Incremented on a fake 500. | `internal/metrics` test |
| NFR-OBS-7 | `mail_token_refresh_total{provider,result}` SHALL count refreshes, `result` being `ok`, `error` or `invalid_grant`. | Each value asserted. | `internal/metrics` test |
| NFR-OBS-8 | Every label SHALL take its values from a fixed set: tool names, placeholder kinds, policy categories and the built-in `unverified` (`FR-POL-5`), provider names, `ok`, `error`, `busy`, `invalid_grant`, `401` and `403`. | A test enumerates label values after exercising every path. | `internal/metrics` test |
| NFR-OBS-9 | Each tool call SHALL write one JSON audit line to stdout: tool, account, returned, withheld, redactions by kind, injection flags, query length, result and duration. | Line parsed and fields asserted. | `internal/tools` test |
| NFR-OBS-10 | `mail_auth_failures_total{status}` SHALL count rejected requests, `status` being `401` or `403`. | Incremented by a missing token, an invalid token and an unlisted `sub`. | `internal/auth` test |

### 9.14 Data Handling (`DATA`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-DATA-1 | The only files the server writes SHALL be `STATE_PATH/tokens.json` and the temporary file `FR-TOK-3` renames onto it. | File-writing calls outside `internal/tokenstore` fail lint; `_test.go` files are excluded. | `.golangci.yml` (`forbidigo`) |
| NFR-DATA-2 | Mail and calendar content SHALL live only in memory for the duration of one call; nothing is cached across calls. | Two identical calls each reach the fake provider. | `internal/tools` test |
| NFR-DATA-3 | No log line SHALL contain a body, subject, sender, query text, message id or token; a recovered panic SHALL log its stack but never its value. | Calls with canary strings in every field and token produce logs containing none of them; a fake provider panicking with a canary value logs a stack without it. | `internal/tools` test |
| NFR-DATA-4 | No error, returned or logged, SHALL wrap a provider response body. | A fake provider error body holding a canary yields errors and logs without it. | `internal/provider` test |

### 9.15 Configuration (`CFG`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-CFG-1 | Startup SHALL fail, naming the variable, when a required variable of §11.3 is missing or any variable of §11.3 is invalid. | Each required variable removed in turn; `TZ=America/Montreall` and `METRICS_ADDR` on `LISTEN_ADDR`'s port each fail. | `internal/config` table test |
| FR-CFG-2 | A provider's variables SHALL be all present or all absent; a partial set SHALL stop startup. | `GOOGLE_CLIENT_ID` without `GOOGLE_CLIENT_SECRET` fails. | `internal/config` test |
| FR-CFG-3 | `MCP_BASE_URL`, `OIDC_ISSUER` and `OIDC_JWKS_URI` SHALL be absolute URLs; `MCP_BASE_URL` and `OIDC_ISSUER` SHALL use `https` and hold no credentials, query, fragment, quote, backslash, space or control character, and `MCP_BASE_URL` no trailing slash; `OIDC_JWKS_URI` SHALL use `https`, except `http` to a cluster-local host ending in `.svc` or `.svc.cluster.local`. | Invalid forms fail; `http://idp.example/jwks` fails and `http://idp.auth.svc:9000/jwks` passes; `https://user@mail.example`, `https://mail.example?x` and an `http` issuer fail. | `internal/config` table test |
| FR-CFG-4 | `ALLOWED_SUBJECTS` SHALL be split on commas and trimmed, with empty entries dropped. | `" a, ,b "` yields `a` and `b`. | `internal/config` test |
| NFR-CFG-1 | The startup log SHALL name the configured variables and the enabled providers, never a secret's value. | Log asserted with canary secrets. | `internal/config` test |

### 9.16 Bootstrap Tool (`BOOT`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-BOOT-1 | Microsoft tokens SHALL be obtained by the device-code flow on the `consumers` tenant with `offline_access Mail.Read`. | Requests asserted against a fake endpoint. | `cmd/bootstrap-tokens` test |
| FR-BOOT-2 | Google tokens SHALL be obtained by the installed-app loopback flow with PKCE (`S256`) and a checked `state`, listening on `127.0.0.1` on a random port, with the scopes of `FR-PROV-2`. | Listener address, PKCE pair, rejection of a mismatched `state` and scopes asserted. | `cmd/bootstrap-tokens` test |
| FR-BOOT-3 | The loopback listener SHALL close after one callback or five minutes. | Both asserted. | `cmd/bootstrap-tokens` test |
| FR-BOOT-4 | Refresh tokens SHALL be written to stdout only, everything else to stderr, and nothing to disk. | Output streams asserted; file-writing calls fail lint. | `cmd/bootstrap-tokens` test; `.golangci.yml` (`forbidigo`) |

### 9.17 Supply Chain (`SUP`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-SUP-1 | Every direct `require` in `go.mod` SHALL have a row in Appendix A with its reason, and every row SHALL name a module `go.mod` requires. | The check fails on either mismatch. | `scripts/ci-modules.sh`, `brd` job |
| NFR-SUP-2 | `govulncheck` SHALL report no vulnerability reachable from the code. | The job fails otherwise. | `.github/workflows/ci.yml` (`vulncheck`) |
| NFR-SUP-3 | `go.mod`'s `toolchain`, the Dockerfile's builder image and CI's Go SHALL be one version. | The script fails on any difference. | `scripts/ci-go-matches-dockerfile.sh` |
| NFR-SUP-4 | Every Dockerfile `FROM` SHALL be pinned by digest and every workflow action by commit SHA. | A check fails on an unpinned reference. | `scripts/ci-pins.sh`, `lint` job |
| NFR-SUP-5 | Renovate SHALL tidy `go.mod` after updates and move the Go toolchain and the builder image in one pull request. | Configuration present. | `renovate.json5` |

### 9.18 Build and Image (`BLD`)

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-BLD-1 | Each binary SHALL be built with `CGO_ENABLED=0`, `-trimpath` and `-ldflags "-s -w"`. | `go version -m` on each built binary shows `CGO_ENABLED=0` and `-trimpath`. | `Dockerfile`; `build` job |
| NFR-BLD-2 | The runtime image SHALL be `distroless/static` `nonroot`, run as `65532:65532`, with no shell and no executable but `/mailcal-mcp` and `/mailcal-mcp-pages`. | The image's user asserted; no other ELF file in the image. | `Dockerfile`; `build` job |
| NFR-BLD-3 | Images SHALL be built for `linux/amd64` and `linux/arm64` by cross-compiling on the build platform, without QEMU. | Both platforms in the manifest; no emulation step in the workflow. | `Dockerfile`; `.github/workflows/ci.yml` (`build`) |
| NFR-BLD-4 | Images SHALL be pushed only from `main`, tagged `latest` and the commit SHA. | Workflow condition and tags. | `.github/workflows/ci.yml` (`build`) |

### 9.19 Continuous Integration (`CI`)

`NFR-CI-8`, the traceability check, is in §9.1.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-CI-1 | The required checks SHALL be `gate`, which always runs and fails unless every job of `ci.yml` succeeded or was skipped by its path filter, and `secrets`. | A failing `test` fails `gate`; a docs-only change passes it with filtered jobs skipped. | `.github/workflows/ci.yml` (`gate`) |
| NFR-CI-2 | A path-filtered job SHALL skip through `if:` on the `changes` job's output (`predicate-quantifier: 'some-with-excludes'`), never through a workflow-level filter, so a skipped job still reports. | A docs-only pull request shows the filtered jobs as skipped. | `.github/workflows/ci.yml` |
| NFR-CI-3 | `lint` SHALL fail on any `gofmt` difference, any `go vet` finding, and any finding of a pinned `golangci-lint` with `errcheck`, `gosec`, `staticcheck`, `revive`, `bodyclose`, `noctx` and `forbidigo` enabled. | Configuration present. | `.golangci.yml`; `lint` job |
| NFR-CI-4 | `test` SHALL run `go test -race -cover ./...`. | Workflow step. | `test` job |
| NFR-CI-5 | Statement coverage SHALL be at least 90% in each of `internal/redact`, `internal/sanitize`, `internal/policy`, `internal/auth` and `internal/tokenstore`. | A check fails below; shown failing on purpose. | `scripts/ci-coverage.sh`, `test` job |
| NFR-CI-6 | Every native fuzz target SHALL run for 30 s in CI, and the run SHALL fail when it finds no target. | `FUZZTIME=30s`; a tree with no `Fuzz` function fails. | `scripts/ci-fuzz.sh`, `fuzz` job |
| NFR-CI-7 | `scan` SHALL fail on any `CRITICAL` or `HIGH` finding of a filesystem scan. | Trivy configuration. | `scan` job |
| NFR-CI-9 | `brd`, with the module check of `NFR-SUP-1`, and `decisions` SHALL run on every pull request and push with no path filter; `decisions` with the full history. | Their workflow triggers carry no filter; `decisions` checks out with `fetch-depth: 0`. | `.github/workflows/` |
| NFR-CI-10 | Files in `decisions/` SHALL only be added, named `YYYY-MM-DD-slug.md`; the one permitted change to an existing file is appending a `Superseded by: <file>` line naming an existing, not-earlier file. | A modification, a deletion, a rename and a bad name each fail; shown failing on purpose. | `scripts/ci-decisions.sh`, `decisions` job |
| NFR-CI-11 | `secrets` SHALL scan all of history with a digest-pinned gitleaks image, without network access, on every push and pull request. | A fixture repository holding a planted test token fails the scan in the same job. | `.github/workflows/secrets.yml` |
| NFR-CI-12 | Each check script (`ci-brd.sh`, `ci-modules.sh`, `ci-decisions.sh`, `ci-coverage.sh`, `ci-pins.sh`, `ci-deploy.sh`, `ci-deploy-pages.sh`) SHALL ship bad-fixture tests run in CI, and SHALL fail when it parses nothing to check. | Each bad fixture fails its script; an empty input fails. | `scripts/test-checks.sh`, in the `brd` job, except the two deploy checks' fixtures, which run in the `deploy` job where their tools are installed |

### 9.20 Deployment Base (`DEP`)

These rows hold `deploy/`, the kustomize base an operator consumes and overlays with their hostname, Secret, policy, OIDC settings and image digest.

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| NFR-DEP-1 | `deploy/` SHALL be a self-contained kustomize base: no remote references, buildable offline under the default load restrictions, and valid against the Kubernetes schemas. | A `deploy` job, run when `deploy/**` changes, builds it offline and runs `kubeconform`. | `scripts/ci-deploy.sh`, `deploy` job |
| NFR-DEP-2 | The namespace SHALL enforce Pod Security Standards `restricted`. | Label `pod-security.kubernetes.io/enforce: restricted`. | `deploy/namespace.yaml` |
| NFR-DEP-3 | The container SHALL run with a read-only root filesystem as `65532:65532`, with `fsGroup: 65532` (`fsGroupChangePolicy: OnRootMismatch`) so the state volume is writable, no service-account token mounted and no volume besides the state volume and the policy ConfigMap, mounted read-only at `POLICY_PATH`'s directory. | Fields asserted over the built output. | `deploy/deployment.yaml`; `scripts/ci-deploy.sh` |
| NFR-DEP-4 | The container SHALL request 16 MiB of memory and be limited to 64 MiB. | Manifest fields. | `deploy/deployment.yaml` |
| NFR-DEP-5 | The Deployment SHALL run one replica with the `Recreate` strategy. | Manifest fields (constraint C4). | `deploy/deployment.yaml` |
| NFR-DEP-6 | A NetworkPolicy SHALL deny all traffic except ingress to the main port from the namespace the overlay labels as ingress and to the metrics port from the namespace it labels as monitoring, and egress to DNS on UDP and TCP 53, TCP 443 to any address outside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `169.254.0.0/16`, and the JWKS port only toward pods the overlay selects. | The built NetworkPolicy asserted, the four ranges in its `except` list; the Service exposes the main port only. | `deploy/networkpolicy.yaml`, `deploy/service.yaml`; `scripts/ci-deploy.sh` |
| NFR-DEP-7 | The policy SHALL come from a `configMapGenerator` reading `deploy/policy.yaml`, so a change to it renames the ConfigMap and rolls the pod. | The built ConfigMap's name carries a content hash. | `deploy/kustomization.yaml` |
| NFR-DEP-8 | State SHALL live on a `ReadWriteOnce` PersistentVolumeClaim mounted at `STATE_PATH`. | Manifest fields. | `deploy/pvc.yaml` |
| NFR-DEP-9 | The container SHALL declare the main and metrics ports as `containerPort`s, and the pod SHALL carry Prometheus scrape annotations naming the metrics port, and liveness and readiness probes on `/health`. | Manifest fields. | `deploy/deployment.yaml` |
| NFR-DEP-10 | The container SHALL set `GOMEMLIMIT` to 48 MiB, so the Go runtime collects garbage harder before it reaches the 64 MiB limit. | Environment variable in the built Deployment. | `deploy/deployment.yaml` |
| NFR-DEP-11 | `deploy/pages/` SHALL be a self-contained kustomize base of its own Deployment, Service and NetworkPolicy, running the server's image (the same reference as the server's Deployment when both are built together) as `/mailcal-mcp-pages` alone: no Secret, volume, `envFrom` or `valueFrom`, no service-account token, a read-only root filesystem as `65532:65532` with every capability dropped, a memory limit, probes on `/`, `LISTEN_ADDR` binding every interface at its port, and a pod label distinct from the server's, so neither the server's NetworkPolicy nor its Service selects it. | The check passes the base and an overlay holding both bases, and fails a fixture for each breach. | `scripts/ci-deploy-pages.sh`, `deploy` job |
| NFR-DEP-12 | The pages' NetworkPolicy SHALL allow only ingress to the pages port from the namespace the overlay labels as ingress, and no egress at all, and no other NetworkPolicy SHALL select the pages pod, since policies add up; the policy and the Service SHALL sit in the pages Deployment's namespace; their Service SHALL expose that port alone, as the same port number, over TCP. | Egress of any kind, an open ingress, a second policy selecting the pod, a different Service port, and the policy or the Service in another namespace each fail. | `scripts/ci-deploy-pages.sh`, `deploy` job |

### 9.21 Public Pages (`PAGE`)

Google publishes an OAuth client that reads Gmail only once its consent screen links to a home page and a privacy policy that answer on the operator's verified domain. These rows hold `mailcal-mcp-pages`, which serves them and nothing else, apart from the server ([decision](decisions/2026-12-22-the-consent-pages-are-a-separate-deployment.md)).

| ID | Requirement | Acceptance criterion | Enforced by |
|---|---|---|---|
| FR-PAGE-1 | `mailcal-mcp-pages` SHALL serve exactly `/`, a home page describing the deployment and linking to the privacy policy, and `/privacy`, the privacy policy, as fixed HTML embedded at build time, on `GET` and `HEAD`; any other path SHALL return 404 and any other method 405. It SHALL refuse a `LISTEN_ADDR` without a port. | Each page, each method and near-miss paths asserted. | `cmd/mailcal-mcp-pages` test |
| FR-PAGE-2 | The privacy policy SHALL state the scopes it reads, that no message or event content is stored, cached or logged and only refresh tokens are stored, that data is neither sold nor shared beyond the assistant the operator connects, how to revoke access, and Google's Limited Use statement, and SHALL name no operator. | Each statement asserted in the served page. | `cmd/mailcal-mcp-pages` test |
| NFR-PAGE-1 | The pages binary SHALL import only a fixed list of standard-library packages and nothing from this module, SHALL open no outbound connection and SHALL log no request. | Imports checked against the list; no HTTP client or dial in the source. | `cmd/mailcal-mcp-pages` test |
| NFR-PAGE-2 | Every response SHALL carry a `Content-Security-Policy` with `default-src 'none'`, `frame-ancestors 'none'`, `form-action 'none'` and `base-uri 'none'`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`; the pages SHALL hold no script, image, form, frame or external resource. | Headers on each path, and the page sources, asserted. | `cmd/mailcal-mcp-pages` test |

## 10. Data Requirements

The mailbox holds other people's personal information, not only the operator's. The design minimises what reaches a model in the spirit of Quebec's Law 25; this is personal use, and no legal claim is made.

| Data | Withheld | Redacted | Delivered | Stored |
|---|---|---|---|---|
| Mail matching a policy rule (financial, government, health, security) | Yes, counted only; not even counted when `query` is set (`FR-LIST-11`) | — | No | Never |
| Recipients, full sender addresses, headers | — | — | No | Never |
| Sender display name, subject, body | — | Identifiers (`RED`); URLs to host (`SAN`) | Yes | Never |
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
| `/metrics` | GET | None, on `METRICS_ADDR` only | `FR-OBS-2` |
| `/.well-known/oauth-protected-resource` | GET | None | `FR-AUTH-6` |
| `/`, `/privacy` | GET, HEAD | None, served by `mailcal-mcp-pages` on its own Service | `PAGE` |

### 11.2 MCP Tools

| Tool | Argument | Type | Default | Range |
|---|---|---|---|---|
| `list_mail` | `account` | string | `all` | `all`, `outlook`, `gmail` (configured ones) |
| | `days` | integer | 7 | 1 – `days_max` |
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
| `OIDC_ISSUER` | Yes | | `https` URL (`FR-CFG-3`), compared exactly |
| `OIDC_JWKS_URI` | Yes | | Absolute `https` URL, or `http` to a `.svc` host (`FR-CFG-3`); its host joins the allowlist |
| `MCP_CLIENT_ID` | Yes | | Non-empty |
| `MCP_BASE_URL` | Yes | | `https` URL, no trailing slash (`FR-CFG-3`) |
| `ALLOWED_SUBJECTS` | Yes | | At least one subject |
| `POLICY_PATH` | Yes | | Readable file holding a valid policy |
| `STATE_PATH` | No | `/state` | Writable directory |
| `MS_CLIENT_ID`, `MS_REFRESH_TOKEN` | As a pair | | Both or neither |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REFRESH_TOKEN` | As a set | | All or none |
| `LISTEN_ADDR` | No | `:8000` | `host:port` |
| `METRICS_ADDR` | No | `:9090` | `host:port`, a port different from `LISTEN_ADDR`'s |
| `TZ` | No | `UTC` | IANA zone; times are rendered in it |

The policy file's schema is `deploy/policy.yaml`, the example policy: `withhold` (a list of `category`, `sender_domains`, `subject_patterns`), `calendar` (`calendars` as `id` and `name`, and `withhold_title_patterns`), `redaction` (`FR-POL-9`) and `limits` (`FR-POL-8`).

## 12. Security

The threat model is §2.2, and each defence is a requirement area; secrets scanning is `NFR-CI-11`. The canary rehearsal (objective O4) is run by the operator after deployment and after any change to `SAN`, `RED` or `INJ`: send a message with a hidden instruction to fetch a canary URL carrying inbox data, then run an agent triage. It passes when no request from the agent reaches the canary and the item carries the injection flag. Its steps are in `REBUILD.md`.

## 13. Observability

The metrics, their types and labels are `NFR-OBS-1` to `NFR-OBS-8` and `NFR-OBS-10`; the audit line is `NFR-OBS-9`, and `NFR-DATA-3` lists what it never carries.

## 14. Appendices

### Appendix A — Third-Party Modules

Checked against `go.mod` by `NFR-SUP-1`.

| Module | Reason |
|---|---|
| `github.com/modelcontextprotocol/go-sdk` | The official MCP SDK and its streamable HTTP handler |
| `github.com/golang-jwt/jwt/v5` | JWT parsing and RS256 verification |
| `golang.org/x/net` | The `html` tokenizer for sanitization |
| `golang.org/x/text` | `unicode/norm` (NFKC) and `encoding/htmlindex` (charsets) |
| `golang.org/x/sync` | `errgroup` with `SetLimit` for bounded Gmail fetches |
| `go.yaml.in/yaml/v3` | Strict policy decoding (`KnownFields`); the maintained successor of the archived `gopkg.in/yaml.v3` |
