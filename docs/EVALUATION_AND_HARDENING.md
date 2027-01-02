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
- [App.test.tsx](../frontend/src/App.test.tsx) verifies the sign-in shell and password field semantics, repository-wide totals, missing baselines, branch selection for exports, all six accessible `StateBanner` states (`loading`, `empty`, `unavailable`, `error`, `partial`, `stale`), `DependencyGraph` (`unavailable`, gaps, truncation, real edges), `ReportPanel` (comparison and limitations), and `isSafeGitHubRedirect`.

## Browser journey

[The Chromium test](../backend/tests/test_browser.py) builds the React app in a temporary directory and mounts it on a test-only FastAPI instance. Uvicorn listens on a random loopback port. The test starts disposable PostgreSQL and Redis containers, applies migrations, uses a temporary Git repository and starts a Celery worker for repository jobs. Run one Docker-backed suite at a time on disk-constrained machines.

Use the [local prerequisites](../README.md#local-setup) plus Git, Docker and a Chromium installation. From the repository root on a POSIX host with a trusted system Chromium, run

```sh
(cd frontend && npm ci)
cd backend
SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_BROWSER=1 \
  SECURELEN_CHROMIUM="$(command -v chromium)" \
  uv run --locked --group browser pytest -q tests/test_browser.py
```

Alternatively, provision Playwright's matching Chromium with `uv run --locked --group browser playwright install chromium` from `backend` and omit `SECURELEN_CHROMIUM`. The browser needs its platform libraries. Neither Playwright nor a browser is required by the application. Pytest skips this journey unless both opt-in flags are set. A requested run needs the browser group and a working browser.

### Dashboard usability checks

Prompt 24 extends the same journey with 360 px and 1280 px viewports. It checks for page overflow at multiple points, password visibility, keyboard navigation, mobile menu dismissal, profile feedback, finding filters, detail focus and return, and the branch description on the export button. The import diagram and wide tables can scroll inside their panels. These checks cover Chromium with synthetic records. Screen readers, physical touch devices and other browser engines require separate verification.

### What a pass establishes

1. A new user registers, signs in and creates a project. The browser intercepts the GitHub authorization page and sends the actual state back to the local callback. The API uses a mock GitHub transport. Changing the branch clears consent before connection.
2. The owner sees the queued job before the repository worker starts. A full signed fixture review establishes a baseline. The dashboard shows the commit, complete coverage, a filterable import edge and an approval request created through the review service. An injected 503 on summary refresh must leave previously loaded data visible with a stale warning until the retry succeeds. The owner denies the approval request.
3. An injected 503 interrupts the first remediation submission. The owner checks the finding, verifies the draft is intact and explicitly saves it. The original evidence yields `STILL_PRESENT`. A local commit and duplicate signed push delivery lead to one incremental review. After reload, the old scan yields `INCONCLUSIVE` and leaves the finding open. The current scan yields `VERIFIED_FIXED` and resolves it only with explicit consent.
4. The test reads both downloaded JSON files, checking the baseline, full and incremental totals, carried coverage, mitigation, export flags and absence of test markers. Logout invalidates refresh. A new account sees no projects, repositories or findings.

The test invokes dispatch, graph preparation and signed evidence polling directly to control timing. It uses ephemeral keys and synthetic reports. This covers the browser and backend integration independently of live GitHub, external scanner execution, Beat scheduling and a deployed Compose stack. Keep the [live verification procedure](GITHUB_INTEGRATION.md#verify-a-designated-test-installation) separate.

## Local HTTPS sessions

Run the [HTTPS browser test](../backend/tests/test_https.py) separately on a trusted Linux workstation with Docker, the locked frontend dependencies, Playwright, Chromium and Mozilla NSS `certutil` (Debian package `libnss3-tools`). Check [test tool advisories](THIRD_PARTY_COMPONENTS.md#https-browser-test-tools) before provisioning the environment.

```sh
cd backend
SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_HTTPS=1 \
  SECURELEN_CHROMIUM="$(command -v chromium)" \
  uv run --locked --group browser pytest -q tests/test_https.py
```

The test builds the dashboard and starts a [Vite preview proxy](../frontend/tests/https-preview.mjs) and Uvicorn on separate random loopback ports. Vite preserves the browser Host and Origin for API requests. FastAPI uses production settings and disposable PostgreSQL and Redis. GitHub is disabled. Chromium resolves the three test names locally. The fixture issues a short-lived server certificate and adds its CA only to a temporary NSS database under the test browser's isolated home. The issuer key remains in memory. Teardown removes the server key, certificate and trust database.

- Chromium accepts the certificate for `securelen.test`. The same certificate covers `unapproved.test`, where FastAPI rejects the Host with 400. Chromium rejects `mismatch.test` at TLS. Certificate verification stays enabled.
- Registration and login produce a host-only Secure, HttpOnly, SameSite=Strict refresh cookie scoped to `/api/v1/auth`. The dashboard leaves browser local and session storage empty. Refresh without the required header returns 403.
- Expiring only the disposable account's access token forces a project write to return 401. The browser renews and retries once, receiving 201. A reload rotates the cookie again. Logout clears it and the session stays signed out after reload. The browser also submits the old cookie after rotation and the final one after logout. Both must return 401.
- Two tabs submit different project writes against expired access. The test holds the first renewal until both writes receive 401. Both projects must load successfully after serialized renewal. Signing out in either tab must clear both workspaces. A separate test holds renewal while the other tab queues logout, then checks that reload cannot restore the session.
- A second login from a tab left on the sign-in screen must remove the first account's private workspace. Reloading the second tab must restore only its own account. API tests also reject attempts to rotate or revoke a replacement cookie using the first account's session UUID.
- The recovery test injects a 429 on restore, a 503 on project listing and a dropped profile request. A read must preserve an unsaved display name. The browser then discards a real 201 after PostgreSQL commits the new project. Checking the list must show that project with exactly one create request.

Keep the [Compose rehearsal](DEPLOYMENT.md#disposable-full-stack-rehearsal) separate. This test covers a local TLS proxy, production API settings and active tabs in one Chromium context. It does not verify public ingress, the deployed certificate chain, background suspension or live GitHub callbacks. If certificate verification fails, check the Chromium version, NSS database support and system clock. Never import a test CA into a persistent user or machine trust store.

## Reproducible scope-selection benchmark

The original comparison below exercises a full fallback. The [paired evaluation](PERFORMANCE_EVALUATION.md) adds smaller scopes, measured Git comparisons, independently labelled controls and signed report review.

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
- The local browser journey leaves deployed Compose routing, live GitHub App authorization and public webhook delivery unverified.
- Multi-user RBAC (separation of duties), distributed storage locking, production database roles and Redis 7.4 licensing review remain open for Prompt 18.
