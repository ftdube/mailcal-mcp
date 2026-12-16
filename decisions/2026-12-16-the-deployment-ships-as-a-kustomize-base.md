# 2026-12-16: The deployment ships as a kustomize base

`deploy/` holds the Deployment, Service, NetworkPolicy, PVC and a namespace enforcing Pod Security Standards `restricted`, and it carries the `DEP` requirements' markers. An operator consumes it as a remote base pinned to a commit, and overlays the hostname, Secret, policy, OIDC settings and image digest. Pod hardening is stated against a standard Kubernetes enforces, rather than a list of fields.

Dropped:
- **Manifests only in the deploying repository, with the `DEP` prefix exempt from the traceability check:** the requirements would be unverifiable here.
- **Example manifests here that the deploying repository copies:** two sources that drift.
- **A Helm chart:** templating, chart releases and chart testing for one Deployment.

Revisit: if more than one operator deploys it with needs a kustomize overlay cannot meet.
