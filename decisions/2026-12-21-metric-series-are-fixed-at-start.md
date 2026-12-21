# 2026-12-21: Metric series are fixed at start

`internal/metrics` creates every series when it starts, at zero: each combination of tool names, placeholder kinds, the policy's categories plus `unverified`, provider names, results and `401`/`403` (`NFR-OBS-8`). An observation whose label value is outside those sets is dropped, not added, so no caller, and no sender through a caller, can grow the series or put content in a label. Series are written sorted by label value, which keeps the exposition comparable with a golden file (`FR-OBS-2`). The same package writes the audit line (`NFR-OBS-9`), since it receives every `tools.Call` already.

`mail_withheld_total{category}` counts withheld mail only. Events shown as busy have no policy category, so they appear in the audit line's `withheld` total and not in the metric. `mail_tool_seconds` uses buckets from 50 ms to 30 s, since a call can wait up to 10 s for a slot before it reaches a provider.

Dropped:
- **The Prometheus client library:** a dependency for seven metrics the standard library writes in a page of code.
- **Series created on first observation:** a dashboard could not tell zero from missing, and the set would depend on what was observed.
- **An `other` value for unknown labels:** it would hide a code path that reports a value outside its set; the label test exercises every path instead.

Revisit: if a metric needs a label whose values are not known at start.
