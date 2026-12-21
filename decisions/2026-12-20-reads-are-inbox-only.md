# 2026-12-20: Reads are inbox-only

`read_mail` returns a message only if it is in the inbox (`FR-READ-6`), the same boundary `list_mail` already keeps (`FR-LIST-8`, `FR-LIST-9`). An id can reach the model from anywhere, including mail an attacker wrote, and without this boundary such an id would open sent mail, archives and other folders, which the server otherwise never shows. Gmail's category tabs and Outlook's Focused and Other views are all inside the inbox, so they stay readable.

Dropped:
- **Read any id, re-applying the policy** (the original design): the policy screens senders and subjects, not folders, so sent and archived mail would be one id away.

Cost: a message archived after it was listed can no longer be read. The folder is checked before the body is requested, so nothing of a refused message but its labels or folder id is downloaded: a Gmail read takes one more request, an Outlook read two (the inbox's folder id, then the message's).

Revisit: if a tool is ever meant to read another folder, which would be a new tool under `FR-COM-1`.
