# 2026-12-16: Each record has one home

| Record | Home |
|---|---|
| Requirements | `BRD.md`: no status, dates or revision history; each row states its acceptance criterion and what enforces it |
| Decisions | `decisions/`: one immutable file each, checked append-only |
| Progress, deferred work, risks | This repository's issues, labelled `deferred` or `risk` where they apply. A requirement with no `BRD:` marker must be named in an open issue (`NFR-CI-8`) |
| Setup and operation | `REBUILD.md` |

Every other place links to the home by ID and never restates it. Status is state: the code with its `BRD:` markers is the state, and git is the history.

Dropped:
- **A status column, checked by CI:** a second statement of what the markers already show.
- **A revision history in the BRD:** git holds it, and a hand-kept copy drifts.
- **Mutable companion files** (`decisions.md`, `next-steps.md`, `RISKS.md`): a rationale or backlog file that is edited in place drifts from what was decided.

Revisit: if issues prove a poor home for deferred work.
