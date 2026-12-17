# mailcal-mcp

Read-only, redacting MCP server for personal mail and calendar. It sits between attacker-written input (anyone can send mail) and a model, so every rule below shrinks what a successful prompt injection can steal or do.

## Hard rules
- **Read-only at every layer.** Provider scopes are read-only; no tool sends, drafts, labels or writes; no tool accepts a URL, recipient or file path.
- **Minimal dependencies.** Standard library first; every third-party module needs a one-line reason in `BRD.md`.
- **No provider SDKs.** Google and Microsoft APIs are raw REST over the one shared `http.Client`, behind the host allowlist.
- **Never log mail content**: no bodies, subjects, senders or query text, and no error that wraps a response body.
- **Tools never fail the protocol**: they return `"Error: ..."` text.
- **Each record has one home.** Requirements in `BRD.md`, with no status or history; rationale in `decisions/`, append-only (only a `Superseded by:` line may be added); progress, deferred work and risks in issues. A requirement ID without a `BRD:` marker must be named in an open issue.
- **One Go version** in `go.mod`'s `toolchain` line and the Dockerfile's builder image; `scripts/ci-go-matches-dockerfile.sh` asserts it in every Go job, and Renovate moves them together.

## Contributing

What an outside contributor must follow that CI does not enforce:

- Branch from `main` as `feature/<name>`, `fix/<name>` or `docs/<name>`, then open a pull request.
- Never commit secrets. A pushed secret is public: rotate it, since rewriting history does not take it back.
- No personal identifiers (domains, hostnames, usernames, emails, IPs) or personal infrastructure in any file except the repository's ownership metadata (`.github/CODEOWNERS`, `LICENSE`, the preset `renovate.json5` extends); deployment specifics arrive through environment and config.
- This file holds only hard rules and non-obvious gotchas, under 1,600 tokens (words × 1.33).
- Code comments only when the why is non-obvious.
