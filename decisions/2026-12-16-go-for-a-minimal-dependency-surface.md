# 2026-12-16: Go, for a minimal dependency surface

The server sits between attacker-written input and a model, so every dependency is attack surface. Go's standard library covers HTTP, JSON, TLS and, with `golang.org/x/net`, HTML tokenizing. The result is a static binary on a distroless image with no shell. Each third-party module must justify itself in BRD Appendix A, and a check holds `go.mod` to that list (`NFR-SUP-1`).

Dropped:
- **Python, reusing an existing MCP server's code:** a larger runtime and dependency tree for the most exposed service. Its behaviour and tests are ported instead.

Revisit: if the official Go MCP SDK falls behind a protocol feature the client requires.
