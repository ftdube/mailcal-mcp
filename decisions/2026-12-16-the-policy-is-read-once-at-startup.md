# 2026-12-16: The policy is read once, at startup

The policy is validated strictly at startup and never reloaded (`FR-POL-1`); a change rolls the pod through a content-hashed ConfigMap (`NFR-DEP-7`). A bad pattern then fails loudly at startup, while the previous pod keeps serving.

Dropped:
- **Live reload:** a bad edit would have to keep the old policy and alert, which adds code and a failure mode for a file that rarely changes.

Revisit: never expected.
