# 2026-12-16: URLs are reduced to their host

Every URL becomes `[link: host]` (`FR-SAN-8`). Paths and query strings carry magic-link sign-in tokens, password-reset tokens, tracking identifiers and exfiltration templates. The host alone still tells the operator where a link points.

Dropped:
- **Keeping the URL and redacting its query string:** paths carry tokens too.
- **Removing links entirely:** loses the "is this phishing?" signal the host gives.

Revisit: if a workflow needs the full link; it would be a separate, explicitly unsafe tool, decided on its own.
