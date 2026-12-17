# 2026-12-16: The deployment ships as a kustomize base

`deploy/` holds the Deployment, Service, NetworkPolicy, PVC and a namespace enforcing Pod Security Standards `restricted`, and it carries the `DEP` requirements' markers. It is self-contained: no remote references, buildable offline under kustomize's default load restrictions (`NFR-DEP-1`). An operator brings it into their own tree as a local directory at a pinned commit (for example, a GitOps controller that includes this repository's source into the deploying repository's), then overlays the hostname, Secret, policy, OIDC settings and image digest. The example policy sits in `deploy/` so the generator can read it. Pod hardening is stated against a standard Kubernetes enforces, rather than a list of fields.

Dropped:
- **Manifests only in the deploying repository, with the `DEP` prefix exempt from the traceability check:** the requirements would be unverifiable here.
- **Example manifests here that the deploying repository copies:** two sources that drift.
- **A remote `resources:` URL to this repository:** many GitOps controllers refuse remote bases, and an offline build would fail.
- **A Helm chart:** templating, chart releases and chart testing for one Deployment.

Revisit: if more than one operator deploys it with needs a kustomize overlay cannot meet.
