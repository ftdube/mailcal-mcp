# 2026-12-16: Redaction is deterministic, with no model

Redaction is regular expressions plus checksums (Luhn, mod-97) and keyword gates, and it over-redacts when unsure. It is auditable, testable with golden files and fuzzing, fast, and adds no dependency.

Dropped:
- **NER or another model:** non-deterministic, hard to test against a fixed corpus, and heavy in memory. In Go it would mean a separate sidecar, never an in-process Python dependency.

Revisit: names or free-text personal information found leaking in practice (tracked as a `deferred` issue).
