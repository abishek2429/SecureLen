# Evaluation and hardening · Prompt 17

This report records the Prompt 17 security hardening review, end-to-end verification and reproducible synthetic comparison benchmark following the [comparison protocol](PROJECT_SCOPE.md#comparison-protocol). No live scanner recall, production speedup or external dynamic testing claim is made.

## Security hardening review and fixes

| Finding | Location | Risk | Fix |
|---|---|---|---|
| Unbounded `tool` / `scanner` query parameters | [routes.py](../backend/app/blue_team/routes.py) | Arbitrary strings echoed into DefectDojo export `test_title`/`tags` and unfiltered `scanner` queries | Locked `tool` to `Literal["semgrep", "gitleaks", "osv-scanner"]` and validated `scanner` with `^[a-z0-9._-]{1,64}$` (`422` otherwise) |
| Missing cross-record binding check inside Red Team worker | [service.py](../backend/app/red_team/service.py) | Defense-in-depth gap if occurrence/scan/branch/commit rows drifted before worker read | Verified `occ.vulnerability_id`, `occ.scan_id`, `occ.branch_id`, `occ.commit_id` and `source.commit_id` match the locked review before tracing |
| Unbounded scan list loaded in memory for reports | [service.py](../backend/app/reporting/service.py) | Memory growth on repositories with large scan histories | Moved exact counts to SQL `COUNT(*)` and capped JSONB tool-unit aggregation to the newest `500` scans per type with an explicit truncation limitation |
| Client-side redirect trust on GitHub OAuth/install buttons | [api.ts](../frontend/src/api.ts), [App.tsx](../frontend/src/App.tsx) | Unchecked `window.location.assign(url)` if an unexpected origin were returned; silent promise rejections | Added `isSafeGitHubRedirect(url)` enforcing credential-free `https://github.com` and surfaced rejected promises via error banner |

## End-to-end test coverage

- [test_e2e_hardening.py](../backend/tests/test_e2e_hardening.py) drives a full owner workflow across PostgreSQL and FastAPI: register/login → create project → baseline Python import graph + signed evidence + OSV finding → Red Team request/approve/execute/verify decision → Blue Team elevated `P1` priority → offline remediation guidance (`ai_used: false`) → remediation record → scoped offline fix retest (`VERIFIED_FIXED` + `RESOLVED`, leaving unaffected OSV finding `OPEN`) → authorized sanitized ZAP lab report import (static baseline untouched) → tenant-isolated summary report → hardening `422` checks → foreign-user `404` across every platform surface.
- [App.test.tsx](../frontend/src/App.test.tsx) verifies the unauthenticated shell (zero demo stats), all six accessible `StateBanner` states (`loading`, `empty`, `unavailable`, `error`, `partial`, `stale`), `DependencyGraph` (`unavailable`, gaps, truncation, real edges), `ReportPanel` (comparison and limitations), and `isSafeGitHubRedirect`.

## Reproducible scope-selection benchmark

Run from `backend`:

```sh
uv run python ../scripts/benchmark_comparison.py
```

Measured 2026-12-31 on this VM (Python 3.12, single-process warm run, synthetic 21-file corpus with 20 Python + TS/TSX source files, 3 edits including `shared/auth.py` and `web/util.ts`, 7 ground-truth affected source units; `mode: scope_selection_only_no_live_scanners`):

| Mode | Selected / denominator | Missed vs ground truth | Notes |
|---|---|---|---|
| `full` | 20 / 20 | 0 | Reference complete source inventory |
| `changed_files_only` | 3 / 20 | 4 (`routes/admin.py`, `routes/profile.py`, `web/client.ts`, `web/view.tsx`) | Misses transitive Python and TypeScript dependents |
| `dependency_aware` | 20 / 20 | 0 | Identified all 7 impact paths and conservatively fell back to `FULL` due to `shared_configuration_or_access_control` (`shared/auth.py`) |

Measured overhead on this synthetic corpus: `graph_extraction_both_revisions = 295.132 ms`, `impact_scope_selection = 3.707 ms`, `peak_python_bytes = 4,236,847` (~4.04 MiB).

## Limitations and threats to validity

- Scope selection was evaluated without running live Semgrep, Gitleaks or OSV-Scanner binaries on connected repositories (the 6 opt-in CLI lab tests were skipped because `SECURELEN_TEST_SCANNER_ARTIFACTS` was absent on this VM).
- Single-process warm benchmark excludes Git I/O, queue latency, cold parser startup and large-repository scaling.
- Interactive browser E2E testing against a running Compose stack and live GitHub App / webhook ingress remain open before production claims.
- Multi-user RBAC (separation of duties), distributed storage locking, production database roles and Redis 7.4 licensing review remain open for Prompt 18.
