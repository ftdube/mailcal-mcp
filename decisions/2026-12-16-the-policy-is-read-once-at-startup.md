# 2026-12-16: The policy is read once, at startup

The policy is validated strictly at startup and never reloaded (`FR-POL-1`); a change rolls the pod through a content-hashed ConfigMap (`NFR-DEP-7`). With one replica and the `Recreate` strategy (`NFR-DEP-5`), the old pod stops before the new one starts, so a bad pattern fails closed: the service is down, never unfiltered, until the change is reverted, and the failing rollout shows in the deploying controller's health.

Dropped:
- **Live reload:** a bad edit would have to keep the old policy and alert, which adds code and a failure mode for a file that rarely changes.

Revisit: never expected.
