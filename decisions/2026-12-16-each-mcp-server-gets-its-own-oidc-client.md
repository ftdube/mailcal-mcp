# 2026-12-16: Each MCP server gets its own OIDC client

This server validates tokens issued to its own client ID (`FR-AUTH-3`). That client is a public PKCE client with a strict redirect URI, bound to the owner only. A token issued for another MCP server then cannot call this one, and each client can be revoked alone. The client lives in the identity provider's configuration in the deploying repository; `REBUILD.md` names the step.

Dropped:
- **Sharing an existing MCP server's client:** one leaked token would open both servers.

Revisit: never expected.
