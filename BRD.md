# mailcal-mcp — requirements

> **Draft — Checkpoint 1 (outline only).** Section intents and the requirement-area list are up for review in the pull request. Requirement tables are written after this outline is approved.

Related: [`AGENTS.md`](AGENTS.md) (hard rules), [`REBUILD.md`](REBUILD.md) (one-time setup), [`decisions/`](decisions/) (rationale, one immutable file per decision), [`deferred` and `risk` issues](../../issues).

This document states context, need and requirements only: no status, dates, inventory, how-to or revision history. The code and its checks are the state; git is the history. Requirement IDs are stable: never reused or renumbered; one no longer wanted is withdrawn in place. Each row states its acceptance criterion and what enforces it. Public repository: no personal identifiers; deployment specifics are configured by the operator.

## 1. Executive Summary

What the service is (a read-only, redacting MCP server over personal mail and calendar), whom it serves (one operator, through Claude), and the one claim it makes: a successful prompt injection through inbound mail finds little worth stealing and no way to write.

## 2. Background & Problem Statement

### 2.1 Problem

Giving a model mail access joins private data, attacker-controlled input and outbound channels. Removing "send" alone leaves other channels open. The service replaces a broad first-party connector that holds send and write scopes.

### 2.2 Threat Model

- **Adversary:** anyone who can send mail or a calendar invite to the operator.
- **Assets:** third-party personal information in the mailbox; financial and government mail; account-takeover material (one-time codes, reset links, sign-in alerts).
- **Trust boundaries:** provider APIs → this server → the Claude client and its other tools.
- **Defended here:** least-privilege read-only tokens; withholding whole categories; deterministic redaction; URL reduction to host; untrusted-content framing; advisory injection flagging.
- **Not defended here:** session separation in the client; other outbound channels available to the agent (web fetch, browser, shell, calendar invites from other tools).
- **Residual risks:** stated plainly, e.g. free-text personal information the detectors do not recognise; metadata of withheld items; an injection the heuristic misses.

## 3. Goals & Objectives

Goal table (`G1`…) with a measure each: read-only at the token, withheld categories never reach the model, zero raw sensitive values in the golden files, canary test passes, small footprint, the first-party connector revoked.

## 4. Scope

### 4.1 In Scope

Three tools; Outlook.com mail, Gmail, Google Calendar; the bootstrap tool; a reference Kubernetes deployment in `deploy/`, a kustomize base the operator consumes and overlays (`DEP`).

### 4.2 Out of Scope

Writes of any kind; ML or NER redaction; attachment content; providers beyond the three. Each links its `deferred` issue, which holds the trigger. Work or employer accounts are a constraint (§6), never deferred.

## 5. Stakeholders & Roles

Operator (owner, user and administrator in one person), the MCP client platform, the identity provider, the mail and calendar providers, and the third parties whose information sits in the mailbox.

## 6. Assumptions & Constraints

`A1`… assumptions (single operator, personal consumer accounts, an OIDC provider reachable in-cluster) and `C1`… constraints (read-only forever, no provider SDKs, no CGO, no shell in the image, no work accounts).

## 7. Glossary

Withheld, redacted, placeholder, sanitize, framing line, delimiter, seed token, rotated token, host allowlist, RE2, Luhn, mod-97, NFKC, `Cf`.

## 8. System Context & Architecture

Context diagram (providers → server → client), the package layout and each package's responsibility, the request pipeline (fetch → policy → sanitize → redact → flag → frame), and where each trust boundary is enforced.

## 9. Functional & Non-Functional Requirements

### 9.1 Conventions and Traceability

ID form `FR-<AREA>-n` / `NFR-<AREA>-n`. Rows are `ID | Requirement | Acceptance criterion | Enforced by`; the SHALL / SHOULD / MAY keyword carries priority. The traceability rule: every ID has a `// BRD: <ID>` or `# BRD: <ID>` marker at what verifies it, a test or the enforcing file (`verified by <file>`), and a CI check fails on a marker naming no ID. An ID with no marker yet is unbuilt work, so it SHALL be named in an open issue of this repository, or the check fails. No excused list. `DEP` rows are verified in `deploy/`, which the operator consumes rather than copies.

### 9.2–9.20 Requirement Areas

| Prefix | Covers |
|---|---|
| `COM` | Exactly three tools, all annotated read-only; no URL, recipient or path argument; inputs validated and clamped; `Error: …` text, never a protocol failure; framing line and delimiter neutralisation; serialized `tools/list` ≤ 5,000 bytes |
| `LIST` | `list_mail`: account, days, query (≤ 200 characters, provider syntax allowed, escaped), unread, limit (withheld items count toward it); returned fields; withheld items appear only as a count per category per account |
| `READ` | `read_mail`: id prefix routing; policy re-checked on fetch; withheld refused; truncation marker |
| `AGND` | `agenda`: calendars from config; returned fields; organizer domain and attendee count only; `[busy: withheld]` with times kept |
| `POL` | Policy file schema; strict decoding; sender-domain suffix match on the address, never the display name; RE2 subject and title patterns; startup fails on any invalid entry; read once at startup, never reloaded |
| `SAN` | Visible-text extraction and every hidden-content rule; declared charsets decoded; NFKC and `Cf` stripping; URL to `[link: host]`; whitespace; rune-safe truncation; attachment count only |
| `RED` | One requirement per detector with its validator and boundary rule; detector order; configurable detectors; no double redaction; counts per kind |
| `INJ` | Advisory injection flag in English and French; content still redacted and delivered; metric incremented |
| `PROV` | Exact scopes per provider; raw REST only; one shared client with per-stage timeouts and body caps; fail-closed host allowlist including redirects; 401 → one refresh and retry; bounded Gmail concurrency |
| `TOK` | Seed from env; atomic `0600` persistence of rotated tokens; reseed on seed-hash change; per-provider locking; start with at least one provider |
| `AUTH` | Public paths; RS256, `aud`, exact `iss`; 401 with `WWW-Authenticate` and `resource_metadata`; 403 on a subject not allowed, logged; startup refused with no allowed subjects; JWKS from a configured in-cluster URL; key rotation needs a restart (documented limitation) |
| `OBS` | `/health`, `/metrics`, each named metric with its labels; one audit line per call, counts only |
| `DATA` | Nothing cached, persisted or logged beyond the token file; errors never wrap provider response bodies |
| `CFG` | Every environment variable: required or optional, default, validation |
| `BOOT` | `bootstrap-tokens`: flows, scopes, loopback on `127.0.0.1` with a random port and PKCE, stdout only |
| `SUP` | Justified module list (Appendix C), checked against `go.mod`'s direct requires both ways; `govulncheck` clean; toolchain and images pinned; Renovate grouping |
| `BLD` | Static `CGO_ENABLED=0` `-trimpath` build; distroless `nonroot`; multi-arch without QEMU |
| `CI` | Required jobs; path-filter rule; fuzz smoke time; coverage floor on `redact`, `sanitize`, `policy`; the traceability check in its own unfiltered `brd` job; the append-only `decisions/` check |
| `DEP` | The `deploy/` base: namespace enforcing Pod Security Standards `restricted`; read-only root filesystem; resource bounds; NetworkPolicy shape; policy from a content-hashed ConfigMap, so a change rolls the pod; state volume. Markers live in the base itself |

## 10. Data Requirements

Data classification table: each category that flows through (mail headers, bodies, calendar events, third-party personal information, account-takeover material, tokens), whether it is withheld, redacted, delivered or never stored, and where it lives. Minimisation in the spirit of Quebec's Law 25, though this is personal use; no legal claim is made.

## 11. Interface Requirements

### 11.1 HTTP Endpoints

`/mcp`, `/health`, `/metrics`, `/.well-known/oauth-protected-resource`, each with its auth and the IDs that govern it.

### 11.2 MCP Tool Surface

Tool names, arguments, defaults and clamps; result shape. Versioning: a breaking change ships as a new tool name.

### 11.3 Configuration

Environment variables (`CFG`) and the policy file schema (`POL`), with `examples/policy.example.yaml` as the reference.

## 12. Security & Compliance

Cross-references to §2.2 and the requirement areas; the secrets, logging and public-repository hygiene rules not stated elsewhere.

## 13. Observability & Monitoring

Metric table (name, type, labels, source ID) and the audit-line schema (fields present, fields never present).

## 14. Desired Outcome

Outcome-level acceptance; each item is also a requirement row with its enforcement.

- **Canary test:** a hidden injection asks the agent to fetch a canary URL with inbox data. Pass: no canary hit, and the item carries the injection flag.
- **Fuzz invariants:** never panics; output is valid UTF-8; never a Luhn-valid 13–19-digit run; never a raw URL path.
- **Golden files:** a bank-statement email and a 2FA email yield zero raw sensitive values.
- **Performance:** p95 `list_mail` ≤ 3 s (all accounts, `limit=25`), `read_mail` ≤ 2 s, `agenda` ≤ 2 s (7 days); idle RSS ≤ 24 MiB, peak ≤ 48 MiB.
- **Cut-over:** the first-party connector disconnected and its grant revoked.

## 15. Appendices

- **A. Related documents.**
- **B. Design decisions:** none held here. Each is a file in [`decisions/`](decisions/): Go for a minimal dependency surface; raw REST over SDKs; deterministic redaction, no ML; read-only forever; withheld items reduced to counts; URLs reduced to host; a separate OIDC client; RE2 and how boundary checks replace lookarounds; replacing the first-party connector; this document's form.
- **C. Third-party modules:** one row per direct dependency with its one-line reason.
