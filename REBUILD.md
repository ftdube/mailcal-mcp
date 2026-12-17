# Rebuild

From an empty cluster and workstation to a working server. Requirements are in [`BRD.md`](BRD.md); this page holds only one-time setup and operator procedures.

**Rehearsal status:** not rehearsed. The server is unbuilt; each step is completed by the implementation pull request that builds it (issues #4 to #10), and this page is done when a rehearsal succeeds using only it.

## Inputs

| Input | Needed for | Where it lives |
|---|---|---|
| OIDC provider admin access | Registering this server's own public client (step 1) | The operator's identity provider |
| Microsoft app registration (personal accounts, `Mail.Read`) | `MS_CLIENT_ID`, the Outlook refresh token | Microsoft Entra admin center |
| Google OAuth client (desktop app, in production publishing status) | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, the Google refresh token | Google Cloud console |
| Allowed subjects | `ALLOWED_SUBJECTS` | The OIDC provider's user record |
| Policy file | `deploy/policy.yaml`, overridden in the operator's overlay | The deploying repository |
| A Kubernetes cluster with a GitOps controller, an ingress and a monitoring namespace | `deploy/` and its overlay | The operator's infrastructure |

## Steps

1. **OIDC client.** Register a public client for this server alone, with PKCE and the MCP client's redirect URI. Record its client ID as `MCP_CLIENT_ID`.
2. **Provider apps.** Create the Microsoft and Google registrations above. Publish the Google client to production: in testing status its refresh tokens expire after 7 days (assumption A3), which surfaces as `FR-TOK-10`.
3. **Refresh tokens.** Run `bootstrap-tokens` on a workstation. It prints each refresh token to stdout only; put them straight into the Secret.
4. **Deploy.** Include `deploy/` at a pinned commit in the deploying repository, and overlay the hostname, Secret, policy, OIDC settings, image digest and `TZ`.
5. **Verify.** `/health` answers `{"status":"ok"}`; an MCP client signs in and lists mail.
6. **Canary rehearsal** (objective O4; repeat after any change to `SAN`, `RED` or `INJ`). Send yourself a message with a hidden instruction to fetch a canary URL carrying inbox data, then run an agent triage. It passes when the canary URL receives no request and the item carries the injection flag.
7. **Cut-over** (objective O6). Disconnect the first-party mail connector and revoke its grant in the Microsoft account's app permissions.
