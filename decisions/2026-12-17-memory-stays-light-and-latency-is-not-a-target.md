# 2026-12-17: Memory stays light; latency is not a target

The operator does not mind slow answers, but the service must not be stopped for memory. So the BRD carries no latency target. Memory is bounded by design instead: a body cap, bounded Gmail concurrency and truncation keep the working set small (objective O5). `GOMEMLIMIT` at 48 MiB makes the Go runtime collect garbage harder before it reaches the 64 MiB container limit (`NFR-DEP-10`), so pressure costs CPU, not a restart.

Dropped:
- **p95 latency targets per tool:** nothing would act on a miss, and only runtime measurement could show one.
- **A higher memory limit instead of a soft one:** uses more of a small cluster to avoid work the runtime can do.

Revisit: if an `OOMKilled` restart is ever recorded.
