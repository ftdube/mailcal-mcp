# 2026-12-16: RE2 boundaries are checked in code

Go's `regexp` is RE2: linear time, so attacker-written mail cannot trigger catastrophic backtracking, but no lookbehind, lookahead or backreferences. Detectors therefore find candidates with `FindAllStringSubmatchIndex`, check the bytes around each match for digit or word boundaries in code, run checksums in code, and replace from the end backwards (`FR-RED-2`, `FR-RED-5`).

Dropped:
- **A backtracking regex module:** reintroduces catastrophic backtracking on untrusted input, and adds a dependency.

Revisit: never expected.
