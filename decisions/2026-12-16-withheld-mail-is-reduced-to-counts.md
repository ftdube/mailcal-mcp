# 2026-12-16: Withheld mail is reduced to counts

`list_mail` shows withheld mail as one count per category per account, such as `health ×2`, with no date, id, sender or subject (`FR-LIST-4`). Listing each withheld item with its date would still tell the model, and anyone who injects it, that health or government mail arrived on a given day.

Dropped:
- **One row per withheld item with date, account and category** (the original design): more metadata and more tokens, for little use to the operator.

Revisit: if the operator needs to locate a withheld message from the client; the provider's own app remains the way to read it.
