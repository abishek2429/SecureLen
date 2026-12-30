# Scanner adapters · design only

Extend the intent of backend/app/ports.py in 07. No executable integration exists. Use one modular registry in the existing worker boundary. Providers cannot change database status or decide whether work was sufficient.

| Proposed boundary | Inputs and outputs |
|---|---|
| describe | Stable tool ID, adapter revision, engine version, artifact digest, supported languages, target units, native full/diff modes, required context, formats, rule and intelligence versions |
| probe | Check local artifact availability, policy approval, license manifest and supported version. Distinguish unavailable, incompatible and disabled |
| plan | Resolve a trusted job reference to tenant, repository, branch, base and target SHAs, snapshot digest, policy, intended units, exclusions and reasons. Return actual units, widening reasons and required budgets. Reject arbitrary arguments and URLs |
| collect | Accept only the job reference. Reauthorize, lease verified input, execute approved adapter under deadline, return bounded sanitized evidence reference, execution state, measurements and coverage |
| parse and normalize | Validate report format and version before use. Emit tool-independent observations, coverage and diagnostics with source rule IDs and artifact provenance. Reject unsafe paths and unknown schema versions |

Prefer native SARIF 2.1.0 for static results or documented tool JSON. Use CycloneDX for inventory where appropriate, not as a substitute for proof of execution. Keep repository-relative path and optional span, stable rule identity, category, CWE where known, confidence, mapped and original severity, evidence reference, detector version and commit. Keep occurrences separate from persistent fingerprints. Do not key identity solely by line number. Remove secret values, match text, credentials, snippets and sensitive paths before persistence, logging or UI. Retain only allowlisted evidence and restricted references. Never persist a raw secret report.

## Execution and coverage

A nonzero findings exit may be expected by a specific pinned tool. Verify exit semantics, output completeness and parse validity together. Record completed, partial, failed, unavailable, unsupported, timed out or cancelled per adapter. Distinguish policy-denied inputs, resource exhaustion, invalid output and transient failures. Retry only transient, idempotent operations. A crash, empty malformed report or skipped language is not a clean assessment.

Track requested, executed, excluded, unsupported, failed and carried-forward units per scanner and rule set, with reasons, source revision, evidence digest and start/end metrics. Actual execution is distinct from report filtering. Persist a coverage manifest referenced from scan coverage metadata. Only credit carried-forward observations with compatible provenance and verified lack of impact. Required unsupported work or unexplained gaps block publication.

| Tool | First assessment | Later work and widening |
|---|---|---|
| Semgrep CE | Supported files and approved rules | Restrict local rules only when context is complete. Include impacted modules. Re-run broadly for policy, shared authorization or global configuration changes. No complete cross-file taint guarantee |
| Gitleaks | Declare snapshot and history coverage separately | Native revision range only with intact ancestry and proven range coverage. Otherwise use the full applicable history or snapshot. Do not equate file deletion with credential rotation |
| OSV-Scanner | All supported dependency roots and lockfiles | Re-evaluate entire affected workspaces, including inherited manifests. Schedule intelligence refreshes even on unchanged code. Record offline database age |
| ZAP | Separate approved isolated lab plan in 15 | Scope by explicit application and environment approval, never automatically derive a live target from code or URLs |

## Publication invariant

After authorized synchronization, first assess all supported inputs, retain findings and evidence and establish a branch-specific baseline only after policy checks. Persist dependency representation when 09 is available. Until then prohibit graph-based narrowing. Backfill or rebuild earlier graphs before incremental use.

For verified pushes compare the exact target with the last trusted baseline. Use old edges for deletions and old names, new edges for additions and new names, both for modifications. Traverse reverse imports including cycles and account for existing findings. File and module imports are neither calls nor data flow. Label unresolved dynamic relationships. Widen per tool for ambiguous ownership, shared authentication, resolver or policy changes, missing history, force pushes, uncertain graphs or incompatible engine, rules or intelligence revisions. Keep periodic full reassessment independent of pushes.

Correlate only proven scope. Preserve untouched observations and their timestamps. Require positive verification of the previously affected unit before resolution. A prior finding absent from a partial result remains open. Persist attempts even when incomplete. Atomically publish sufficient coverage and findings with expected branch version, head and baseline. Reject stale results, including retries of superseded jobs. Red review records evidence and uncertainty. Blue review prioritizes remediation and verifies fixes. Neither review can override missing coverage.

## Isolation and testing

Use a disposable non-root execution boundary with a read-only verified snapshot, no host sockets or credentials, default-deny egress and separate bounded scratch. Use fixed argv, trusted config outside input, no repository plugins, imports, dependency installation or scripts. Enforce CPU, memory, output, process, wall time, disk and inode limits. Kill descendants and clean up on timeout. Docker alone is insufficient. Test fixtures must cover malformed reports, partial units, secret canaries, hostile paths, duplicate delivery, stale jobs, version drift and comparisons with complete runs. No scanner may accept arbitrary task payloads.
