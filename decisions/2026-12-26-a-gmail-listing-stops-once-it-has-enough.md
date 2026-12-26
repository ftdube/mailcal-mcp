# 2026-12-26: A Gmail listing stops once it has enough

Gmail refuses requests past a per-minute quota, and a listing used to fetch all `list_max` messages whatever `limit` asked for. With retries in place ([decision](2026-12-26-a-rate-limited-403-is-retried.md)), bursts were still refused, and the error's reason, `rateLimitExceeded`, confirmed the cause. A listing now fetches 10 messages at a time and stops once `limit` of them are readable (`FR-LIST-3`). By Google's published costs, the default `limit` of 25 falls from about 3,005 units to 1,805 when 5 or fewer of the first 30 are withheld, and a `limit` of 10 or less can fall to 605.

Steps of 10, not one: the withheld counts cover only what was scanned, so with a step of one a caller could raise `limit` until the count moved, and so place a withheld message between two delivered ones and date it, which `FR-LIST-4` exists to prevent. With 10, it learns the block of 10 the message lies in. `days` and repeated calls already reveal roughly when withheld mail arrived.

Dropped:
- **Longer waits between retries**: a call would hold one of the two slots for a minute, and a client may give up first.
- **`format=metadata` for the scan**: it omits the MIME parts, so each delivered message would need a second fetch for its attachment count, and the default listing would cost more than this.
- **The same for Outlook**: one request returns the whole page.

Cost: Gmail's withheld counts, and `mail_withheld_total`, cover fewer messages. Gmail lists by delivery, so mail delivered late can fill a short listing ahead of newer mail.

Revisit: if `rate limited` errors remain common.
