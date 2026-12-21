# 2026-12-21: Results are framed plain text with unforgeable delimiters

Every tool result is plain text: the framing line (`FR-COM-7`), then one item per message or event. An item's header line holds only values the server produces or constrains to a fixed shape (id, time, a sender or organizer domain of letters, digits, dots and hyphens, counts, the configured calendar name, the injection flag), and its untrusted fields sit between `⟦untrusted⟧` and `⟦/untrusted⟧` (`FR-COM-8`). The server removes both bracket characters, `⟦` and `⟧`, from untrusted text, turning them into `[` and `]`, so neither marker can be written by a sender, whatever the text around it.

Dropped:
- **Structured JSON results**: the model reads text either way, and JSON escaping would make the redacted text harder to scan without making it any more trusted.
- **Random per-call delimiters**: unforgeable without stripping anything, but they change every call, so results could not be compared with golden files.
- **Markup tags such as `<untrusted>`**: mail is full of angle brackets, and the injection heuristic already treats fake tags as a sign of injection.

Cost: a sender's own `⟦` and `⟧` are shown as `[` and `]`.

Revisit: if a client renders tool results in a way that hides these brackets.
