# 2026-12-16: Raw REST over provider SDKs

Each provider is called over plain `net/http` through the one host-allowlisted client (`FR-PROV-6`). The service uses a handful of read endpoints, and an SDK would bring hundreds of packages, its own HTTP stack (which bypasses the allowlist unless carefully wired) and write methods the code could call by mistake.

Dropped:
- **Google's and Microsoft's Go SDKs**, and `golang.org/x/oauth2`: dependency weight, and a second HTTP path to police.

Revisit: if a provider changes its API faster than a hand-written client can track.
