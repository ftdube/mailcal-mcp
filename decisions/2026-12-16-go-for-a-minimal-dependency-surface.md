# 2026-12-16: Go, for a minimal dependency surface

The server sits between attacker-written input and a model, so every dependency is attack surface. Go's standard library covers HTTP, JSON, TLS and, with `golang.org/x/net`, HTML tokenizing. The result is a static binary on a distroless image with no shell. Each third-party module must justify itself in BRD Appendix A, and a check holds `go.mod` to that list (`NFR-SUP-1`).

Dropped:
- **Python, reusing an existing MCP server's code:** a larger runtime and dependency tree for the most exposed service. Its behaviour and tests are ported instead.
- **`MicahParks/keyfunc/v3` for JWKS handling:** its own refresh and rate limiting would fight the refetch rules of `NFR-AUTH-2` and the shared, allowlisted client; parsing RSA keys from a JWKS takes the standard library and a few dozen lines.
- **`prometheus/client_golang` for metrics:** about ten indirect modules for seven counters and one histogram; the text exposition format is written directly and held to a golden file.

Revisit: if the official Go MCP SDK falls behind a protocol feature the client requires.
