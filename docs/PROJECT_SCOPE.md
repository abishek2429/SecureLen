# Project scope

SecureLen studies whether dependency-aware reassessment can reduce work while preserving coverage for Python and JavaScript/TypeScript web applications. Future goals include persistent findings across commits, controlled validation, remediation guidance, fix verification and reports.

Phase 1 provides development infrastructure, process liveness and project identification only. It accepts no repositories or credentials through the UI. Phase 2 adds database mappings and migrations. Phase 3 adds account and project APIs and diagnostic background processing. There are no automated fixes, AI calls or production guarantees. The original autonomous defense concept remains a research aspiration. Performance and detection accuracy are unknown.
Phase 4 supports optional GitHub App metadata and branch monitoring configuration via the API. Phase 5 supports queued Git retrieval and commit snapshots. Phase 6 adds optional authenticated GitHub pushes. Phase 7 verifies CLI contracts on inert fixtures. Phase 8 adds [signed evidence review](FULL_ASSESSMENT.md), findings and baseline management. Automatic scanner execution on connected repositories remains outstanding. Prompt 09 adds [static import graphs](IMPORT_GRAPHS.md) and reverse queries independently of scanner execution.

## Research contribution

Evaluate branch-specific baseline management, dependency-aware scope selection and coordination of established tools. Tie validation and remediation to the same historical evidence. Compare matched full and incremental runs on coverage, missed findings, incorrect closures, fallback frequency, time and resource cost. See the [research and reuse decisions](OPEN_SOURCE_STRATEGY.md) and [phase gates](DEVELOPMENT_ROADMAP.md).

## Delivery priorities

The mandatory MVP covers authentication, authorized GitHub connection and synchronization, a real full assessment of supported code, secrets and dependencies, a trusted branch baseline, push monitoring, change detection, dependency-aware incremental runs, persistent findings, basic remediation, fix verification, a usable dashboard and a security report.

Keep core workflows usable without AI, enhanced graph analysis, interactive visualization, dynamic tests, advanced correlation, analytics or an external triage service. Defer optional features when infrastructure or time is limited. Universal language coverage, guaranteed detection, autonomous code changes, arbitrary target execution, enterprise scaling and Kubernetes are outside initial scope.

## Comparison protocol

Use deterministic Python and JS/TS histories with known changes to findings, related modules, authentication and dependencies. Include renames, deletions, fixes, failures, missing baselines and non-linear history. Keep any vulnerable lab applications authorized and isolated.

Compare full, changed-files-only, dependency-aware and, where supported, native incremental modes on identical revisions, initial baseline, tool versions, policy, rules, advisory data and resource budgets. Record cache conditions, repetitions and exclusions. Report elapsed and per-tool time, selected versus actually analyzed files, CPU and memory where measurable, detections, misses relative to full, false positives against reviewed ground truth, fix verification accuracy and fallback frequency. Separate the full-run reference from ground truth. Include failures, denominators, variability, limitations and threats to validity. Do not infer coverage from speed.
