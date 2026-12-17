# 2026-12-17: Signing keys are refetched on an unknown key

The JWKS is cached in process. A token naming a key the cache does not hold triggers one refetch, at most once per 5 minutes after a successful fetch. A failed fetch does not start that window: it is retried no sooner than 10 s later, so a brief identity-provider outage delays recovery by seconds, not minutes, and an unreachable JWKS never stops startup (`NFR-AUTH-2`). An identity-provider key rotation is then picked up without a restart, and a flood of tokens with made-up key IDs cannot turn the server into a JWKS request amplifier.

Dropped:
- **Cache once, restart on rotation** (the original design): every rotation is an outage until someone restarts the pod.
- **Refetch on every unknown key, unlimited:** an unauthenticated caller could drive one JWKS request per request.

Revisit: never expected.
