---
name: securelen-incremental-analysis
description: Review SecureLen change sets, per-tool scope, baseline advancement or finding resolution.
---

1. Check docs/SCANNER_ARCHITECTURE.md. Identify the trusted successful branch baseline, target SHA and policy versions. A synchronized head alone is insufficient.
2. Include additions, edits, old and new rename paths and removals. Consider reverse dependents in both snapshots, shared configuration and dependency roots.
3. Record reasons and exclusions per tool. Widen uncertain scope to full coverage or report incomplete when impossible.
4. Compare with a full run under identical inputs. Preserve unobserved findings. Require comparable successful coverage for closure and reject stale or partial baseline writes.
