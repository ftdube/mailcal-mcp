# 2026-12-22: The consent pages are a separate Deployment

Google publishes an OAuth client that reads Gmail only once brand verification passes: its consent screen must link to a home page and a privacy policy that answer, on a domain the operator has verified. Without publishing, the client stays in testing status and its refresh tokens expire every 7 days (assumption A3).

The two pages are served by `mailcal-mcp-pages`, a binary of their own built into the server's image, run by a Deployment of their own from `deploy/pages/`, a base beside the server's. The pod holds no Secret, no volume and no token, and its NetworkPolicy allows ingress from the ingress namespace only and no egress at all. Its label differs from the server's, so the server's NetworkPolicy and Service never select it. The binary imports only the standard library, and the pages are embedded at build time, so the privacy policy changes with the code it describes.

Dropped:
- **Served by the server itself**: two unauthenticated routes in the process that holds the tokens, for pages that need none of it.
- **A sidecar in the server's pod**: it would share the pod's network namespace and NetworkPolicy, so it could reach the server on localhost and inherit its egress to Google, Microsoft and the issuer, and it would restart with the server.
- **A third-party static server such as Caddy**: a new image to pin, scan and update, for two fixed pages.
- **Pages hosted elsewhere, outside this repository**: the privacy policy would drift from the code it describes.

Cost: one more pod, of a few megabytes, and a second binary in the image, which the image check now allows by name.

Revisit: if Google's requirements for a published client change, or if a page ever needs anything beyond fixed text.
