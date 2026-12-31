# Blue Team vulnerability management and intelligence

Prompt 13 adds coverage-aware vulnerability lifecycle management, deterministic triage priorities, occurrence-linked remediation tracking, offline OSV advisory linking and an evaluated one-way DefectDojo export format. SecureLen remains authoritative for branch fingerprints, occurrence history, coverage and closure decisions. No external triage service or live advisory network call is added.

## Configuration

Apply migration `d9a73b1c4e20` from `backend` with `uv run alembic upgrade head`. No new environment variables, credentials or third-party dependencies are required. The reconciliation task `securelen.blue.reconcile` runs on the existing `securelen.blue` queue with opaque `branch_id` and `scan_id` arguments.

## Lifecycle and coverage gates

Allowed transitions:

- `OPEN` / `REOPENED` → `UNDER_REVIEW`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`
- `UNDER_REVIEW` → `OPEN`, `CONFIRMED`, `FALSE_POSITIVE`, `RESOLVED`
- `CONFIRMED` → `UNDER_REVIEW`, `FALSE_POSITIVE`, `RESOLVED`
- `RESOLVED` / `FALSE_POSITIVE` → `REOPENED`

Transitioning to `RESOLVED` requires a `verification_scan_id` on the same branch that is `COMPLETED`, has `COMPLETE` coverage, is not `limited`, shows `state="completed"` for the finding's `detection_source`, is not older than `last_scan_id`, and contains zero occurrences of the finding. Both resolution and remediation verification require [current evidence and fresh coverage](FULL_ASSESSMENT.md#using-evidence-for-a-retest). Ineligible evidence returns HTTP `409` and leaves the decision unchanged.

[`reconcile_branch_scan`](../backend/app/blue_team/service.py) updates `last_scan_id` chronologically only for findings observed in that scan, reopens `RESOLVED` findings when reobserved (`RESOLVED → REOPENED`), and preserves all absent findings untouched (including on partial or failed reports).

## Priority and OSV intelligence

Priorities (`P1`–`P4`) are computed deterministically from stored severity, lifecycle status and verified Red Team review status, with explicit `priority_reasons`. When severity is `null` and no Red Team verification exists, priority stays `null` (`severity_unknown`); no score is invented.

OSV/GHSA/PYSEC/CVE/RUSTSEC advisory IDs are strictly validated and linked without outbound HTTP requests. When no local offline advisory database is loaded, `intelligence_status` reports `advisory_id_only` (or `unavailable` for unstructured OSV entries) with `summary: null`.

## Remediation tracking

`POST /api/v1/blue-team/findings/{vulnerability_id}/remediations` creates a `PENDING` remediation record. When `occurrence_id` is supplied, SecureLen verifies it belongs to the target finding and branch and binds `scan_id` and `commit_id` directly from that occurrence. `source` accepts `MANUAL`, `OSV_ADVISORY`, `INTERNAL_PLAYBOOK` or `RED_TEAM_REVIEW` (when `OSV_ADVISORY`, any validated advisory ID from the finding category is linked automatically).

`POST /api/v1/blue-team/remediations/{remediation_id}/verify` checks a complete covering scan on the same branch:

- Absent finding → `verification = VERIFIED` (explicit status transition still required to resolve the finding).
- Still-observed finding → `verification = FAILED` and reopens the finding if it was `RESOLVED`.

## DefectDojo export evaluation

Per the [open-source strategy](OPEN_SOURCE_STRATEGY.md#defectdojo-boundary), deploying DefectDojo remains **deferred** to avoid duplicating persistence, queues and identity. Instead, `GET /api/v1/blue-team/repositories/{repository_id}/export/defectdojo` returns a read-only, one-way JSON payload scoped by `branch_id` and `tool` with:

- `authoritative_source: "securelen"` and `mode: "one_way_export_only"`
- `close_old_findings: false` hardcoded so partial exports can never close missing findings
- Tenant/project/repository/branch/tool isolation in `product_name`, `engagement_name`, `test_title` and tags
- Stable `unique_id_from_tool` and sanitized metadata only (no raw source or secrets)

## Limitations

- No live outbound OSV advisory sync or CVSS enrichment is configured; advisory summaries remain `null` until an approved offline feed is provisioned.
- Automatic scanner execution on connected repositories (Prompts 08/11) and AI-assisted remediation/retest workflows (Prompt 14) remain separate phases.
- DefectDojo export is JSON payload generation only; no outbound HTTP client or external DefectDojo server is deployed or tested live.
