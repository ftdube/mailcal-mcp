# 2026-12-25: Listings carry no provider preview

`list_mail` shows no snippet (`FR-LIST-2`). Gmail's `snippet` and Graph's `bodyPreview` are built by the provider from the raw body, and hidden elements are included. The first canary rehearsal showed this: a `display:none` instruction was dropped from the `read_mail` body (`FR-SAN-3`) but appeared word for word in the listing's snippet. URL reduction, redaction and the flag still applied, but hidden text reached the model, which `SAN` exists to prevent.

Dropped:
- **A snippet cut from the sanitized body**: each listed message would need its full body downloaded, multiplying the listing's size and its share of the provider's per-user quota.
- **Cleaning the provider's preview**: it is plain text already, so the markup that marked the text as hidden is gone and cannot be detected.

Cost: triage goes by sender, domain and subject, and the agent reads a message when those are not enough.

Revisit: if a provider offers a preview built from visible content only.
