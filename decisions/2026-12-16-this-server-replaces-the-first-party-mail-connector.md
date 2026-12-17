# 2026-12-16: This server replaces the first-party mail connector

The first-party Microsoft 365 connector held `Mail.Send`, `Mail.ReadWrite`, `MailboxSettings.ReadWrite`, `Files.ReadWrite.All`, `Calendars.ReadWrite` and `People.Read` on a personal account, and delivered mail to the model unfiltered. This server holds `Mail.Read` only, and withholds and redacts before delivery. Cut-over: the connector is disconnected and its grant revoked once this server passes the canary rehearsal (`REBUILD.md`).

Dropped:
- **Keeping the connector alongside this server:** its scopes remain the outbound and write channel the threat model removes.

Revisit: if the first-party connector offers read-only scopes and content filtering.
