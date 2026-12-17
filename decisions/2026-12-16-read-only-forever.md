# 2026-12-16: Read-only, forever

No tool sends, drafts, labels, marks read or writes calendars, and no token holds a write scope (`FR-COM-2`, `FR-PROV-1`, `FR-PROV-2`). A server that can write turns a successful injection into an action; one that cannot limits the damage to what it reads.

Dropped:
- **Drafts only:** a draft still writes to the mailbox, and an injected draft with a convincing recipient is one click from sent.

Revisit: only through a new decision record that names the scope, the tool and how its abuse is bounded.
