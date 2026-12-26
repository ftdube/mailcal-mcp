# 2026-12-26: A rate-limited 403 is retried

Google refuses a request over its per-minute quota with a 403 whose reason is `rateLimitExceeded` or `userRateLimitExceeded`, and asks clients to retry with exponential backoff. Its published costs are 5 units for a Gmail listing and 60 for each message fetched with `format=full`, against 6,000 units per user per minute. A `list_mail` that scans 50 messages therefore costs about 3,005, so two or three within a minute reach the limit, and one refused fetch failed the whole listing: the same call was refused, then answered moments later. The server kept no reason for those refusals, so the cause was inferred from that pattern. A 403 now names its reason from a fixed list (`FR-PROV-13`), so the next one confirms or refutes it. Such a 403 is now retried (`FR-PROV-12`); waiting is acceptable because latency is not a target ([decision](2026-12-17-memory-stays-light-and-latency-is-not-a-target.md)).

Dropped:
- **Retrying every 403**: a missing scope or a domain policy does not pass with time.
- **Retrying 429 and 5xx too** (`FR-PROV-11`): neither has been the cause of a failed listing.
- **`format=metadata`, at 20 units**: it omits the MIME parts, so the attachment count (`FR-LIST-2`) would be lost.
- **Delivering a partial listing**: a missing message would look like no message.
- **Showing any reason as sent**: provider text would reach the model unchecked; one outside the list shows as `unrecognized reason`.

Cost: a refused call holds one of the two call slots while it waits, so others may get `busy, retry` (`NFR-PROV-1`). A listing still costs as much, so a long burst can outlast the retries.

Revisit: if `rate limited` errors still appear, by scanning fewer messages per listing.
