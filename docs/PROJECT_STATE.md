# SecureLen project state

- **Deferred** — Prompt 20 live verification is on hold at user request. [Read-only verification](GITHUB_INTEGRATION.md#verify-a-designated-test-installation) is available. The workspace has no configured SecureLen GitHub App, designated test installation or approved HTTPS webhook URL.
- **Last completed locally** — Prompt 29 verified [dashboard recovery](USER_GUIDE.md#recovering-from-an-interruption) after throttling, service outages and lost write responses.
- **Next** — Proposed Prompt 30, support project selection beyond the first 100 active projects using the existing paginated API. Check navigation, selection and error recovery with disposable accounts. Keep deployment and live App verification on hold.
- **Outstanding** — Production readiness gates remain open: verify release image provenance and advisories, review Redis 7.4 RSALv2/SSPLv1 licensing, verify target-host DB grants, provision TLS ingress and isolated storage, verify live GitHub App + webhook delivery, automate live scanner execution (Prompts 08/11), add multi-user RBAC (Prompt 12), configure an approved AI provider if desired (Prompt 14), and provision an isolated lab before enabling dynamic execution (Prompt 15).

## Working foundation

- 01–03 verified locally. React landing page, FastAPI identity and project ownership, SQLAlchemy and Alembic, PostgreSQL, Redis and Celery. See [setup](../README.md) and [API](API_DESIGN.md).
- 04 implemented with mocked GitHub App verification. 05 verified with local Git histories, disposable services and mocked authorization. Initial and manual jobs prepare exact snapshots. See [GitHub](GITHUB_INTEGRATION.md) and [synchronization](REPOSITORY_SYNC.md).
- 06 verified locally with signed synthetic pushes. [Webhook setup](GITHUB_INTEGRATION.md#push-webhooks) requires migration 45a122b1bf20, an API secret, one Beat scheduler and both worker queues. PostgreSQL holds replay protection and per-connection dispatches. GitHub access is mocked. No live delivery verified.
- 06A verified against the [audit](IMPLEMENTATION_AUDIT.md), [reuse strategy](OPEN_SOURCE_STRATEGY.md), [register](THIRD_PARTY_COMPONENTS.md), [adapter design](SCANNER_ARCHITECTURE.md) and six specialist skills.
- 07 verified [adapter contracts and CLI fixtures](SCANNER_ARCHITECTURE.md) for Semgrep CE 1.190.0, Gitleaks 8.30.1 and OSV-Scanner 2.8.1. Only the test suite has an executable runner. No dashboard.
- 08 adds [review of existing signed evidence](FULL_ASSESSMENT.md) after synchronization, a dedicated Celery queue, owner-only status and findings, and guarded branch publication. Configure migration f6c82112c982, reviewer public key, policy digest, private inbox and Beat. No signing key belongs in SecureLen.
- 09 adds migration b73e0126ca42 and a trusted operator command to prepare or query the synchronized revision and backfill an existing eligible baseline. It reuses the signed review and sync contracts without requiring automatic scanning. No graph operation advances trust. See [component pins](THIRD_PARTY_COMPONENTS.md#prompt-09-import-graph-dependencies) and [parser isolation requirements](SECURITY_MODEL.md#static-import-analysis).
- 10 adds an operator-only comparison between the trusted scan and synchronized head. Git supplies exact tree differences and NetworkX supplies import traversal. No new dependencies or migration. File-local review is opt-in by approved policy digest. The comparison alone cannot certify coverage.
- 11 adds opt-in PUSH review and periodic refresh on the existing baseline queue. A signed, verified reuse decision can advance a compatible branch baseline. Fresh and carried counts stay separate. See [configuration and verification limits](CONTINUOUS_REVIEW.md). No new migration or dependency.
- 12 adds migration c8f412e9a301, opt-in [approval-gated Red Team coordination](RED_TEAM.md), owner-scoped `/api/v1/red-team/reviews` endpoints, and the `securelen.red.review` task on the existing `securelen.red` queue. Only allowlisted static evidence review and NetworkX reverse-import candidate tracing run; dynamic, network, egress and unrestricted agent flags are rejected. No new dependency.
- 13 adds migration d9a73b1c4e20 extending `remediations` with optional occurrence/scan/commit/owner/priority/advisory linkage, [Blue Team vulnerability management](BLUE_TEAM.md) under `/api/v1/blue-team`, coverage-aware `RESOLVED` gates, `securelen.blue.reconcile` reopen/preserve reconciliation on `securelen.blue`, deterministic priorities, offline OSV advisory ID linking and a read-only one-way DefectDojo JSON export (`close_old_findings: false`). No new dependency or service.
- 14 adds [offline remediation playbooks, opt-in grounded AI suggestions and scoped offline fix retests](REMEDIATION.md) under `/api/v1/remediation`, reusing `app.ports.IntelligenceProvider`, `Remediation` (`source="AI_ASSISTED"`), `ScanTarget`, and `AuditLog`. No new migration, dependency or automatic patching.
- 15 adds migration e1b52c7f9d40 (`dynamic_assessments`) and opt-in [authorized ZAP lab report import](DYNAMIC_ASSESSMENT.md) under `/api/v1/dynamic` with canonical origin allowlist, active expiry window, budgets (`redirects_allowed: false`), origin containment and raw evidence redaction. Live dynamic execution is deferred. No new dependency.
- 16 adds tenant-isolated `/api/v1/reports` summary and bounded import-graph endpoints (`backend/app/reporting/`), plus the full React 19 dashboard (`frontend/src/`) covering sign-in/register with in-memory access tokens, projects, GitHub links, sync/scans, findings, Red/Blue reviews, SVG/table dependency graph, offline guidance, scoped fix retests, JSON/DefectDojo export and settings with accessible loading/empty/unavailable/error/partial/stale states. Zero new npm or Python dependencies and zero demo statistics.
- 17 adds four hardening fixes (`tool`/`scanner` validation in Blue Team routes, cross-record binding checks in Red Team worker, SQL-count/500-scan cap in reporting, `isSafeGitHubRedirect` + error handling in frontend), end-to-end journey test (`backend/tests/test_e2e_hardening.py`), reproducible comparison benchmark (`scripts/benchmark_comparison.py`), and [evaluation report](EVALUATION_AND_HARDENING.md).
- 18 adds multi-stage `backend/Dockerfile` (with `git` and non-root user), unprivileged `frontend/Dockerfile` + `nginx.conf`, `compose.production.yaml`, CycloneDX 1.5 SBOM generator (`scripts/generate_sbom.py`), [deployment/backup/restore/rollback runbook](DEPLOYMENT.md), [user & demo guide](USER_GUIDE.md) and [academic technical report](ACADEMIC_REPORT.md). No new application dependency.

- 19 uses the existing owner-scoped installations, discovery, connect and status endpoints. Connection selects the monitored branch for synchronization and review. Graph requests use its branch ID. No new dependency, API route or database migration.

- 20 adds the read-only GitHub verification CLI. Live delivery remains deferred.
- 21 publishes private receipts alongside complete baselines and exposes owner-only summaries. Missing or inconsistent prior receipts require full review for carry. Closure requires current, fresh coverage. Earlier history is preserved. No migration or dependency change.

- 22 adds an optional locked Playwright browser group for tests only. No new runtime dependency or migration. The browser uses mocked GitHub, signed test reports and isolated local services.

- 23 reuses the local Git, graph, scope and evidence modules. The benchmark requires no new dependency, migration or runtime configuration. Pinned CLI controls are separate from the paired synthetic reviews. Live execution time and detection accuracy remain open.

- 24 uses existing React, Tailwind, native controls, local SVG artwork and Playwright. The dashboard uses report totals, separates branch revisions and ties DefectDojo exports to the selected monitored branch. Findings filtering covers loaded rows. No API, dependency, environment or migration changes.

- 25 pins [deployment inputs](THIRD_PARTY_COMPONENTS.md#deployment-build-inputs), uses a dedicated Compose project and separates administrator, migration and runtime secrets. The setup jobs are explicit. Keep the development database separate and preserve existing volumes. The template starts with external integrations disabled. No application dependency or schema revision changed.

- 26 adds an opt-in Compose exercise for nginx, authentication, the five active worker queues, Beat and recovery. The API has a 150-second startup grace period. Existing readiness and individual probe timeouts still apply.

- 27 adds an opt-in Linux Chromium test for TLS, proxy host enforcement, renewal after access expiry, session restoration and logout. It shares the UI build and user actions with the existing browser journey. No runtime contracts or package locks changed. Review the [NSS advisory](THIRD_PARTY_COMPONENTS.md#https-browser-test-tools) before provisioning another test host.

- 28 serializes cookie changes using Web Locks. BroadcastChannel clears stale workspaces without transmitting credentials. The [API session binding](API_DESIGN.md#authentication-and-access) reuses the existing session UUID. No migration or new dependency. Each tab retains its own bearer. Alternating tabs can consume additional auth requests.

- 29 adds [interruption recovery](USER_GUIDE.md#recovering-from-an-interruption) using existing React state, Fetch, Redis and the browser harness. A single [confirmed bearer rejection](API_DESIGN.md#authentication-and-access) can trigger renewal and retry. Timeouts, service errors and lost replies never trigger automatic resubmission. No new dependencies or migration.

## Decisions and blockers

Retain the modular backend and workers. Synchronization cannot certify coverage. Preserve branch-specific trusted state and unassessed findings. See [branch semantics](ARCHITECTURE.md#branch-state-contract) and [MVP priorities](PROJECT_SCOPE.md#delivery-priorities).

Live private GitHub and webhook verification requires an authorized App, test repository, secrets and reachable HTTPS ingress. Before operational use require appropriate content licenses, provenance checks, isolated execution with verified quotas and an authorized immutable snapshot resolver. Fixture inputs cannot be used as security policy. Gitleaks reports have partial coverage. Semgrep uses the experimental native CLI. OSV ran with synthetic local data only. Deployment resource limits, distributed storage locking and server license review remain open.

## Latest local checks

2027-01-02 for Prompt 29.

- From frontend, `npm test` passed 26 tests. `npm run lint` and `npm run build` passed. From backend, the lock check, Ruff lint and formatting passed. `uv run --locked --group browser pytest -q --tb=short` passed 133 with 96 opt-in skips.
- The first combined browser and API run exposed a test-order issue. The diagnostic producer retained an earlier module’s retired Redis address. The test now builds its producer against the active fixture.
- From backend, `SECURELEN_CHROMIUM="$(command -v chromium)" SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_HTTPS=1 SECURELEN_TEST_BROWSER=1 uv run --locked --group browser pytest -q --tb=short tests/test_https.py tests/test_browser.py tests/test_api.py tests/test_security.py tests/test_health.py` passed all 18 on rerun, including 14 previously skipped cases. The other 82 opt-in tests were outside this run. The [browser checks](EVALUATION_AND_HARDENING.md#local-https-sessions) covered retained drafts, stale data and a lost project response after a real commit with exactly one create request.
- Tests use local Chromium, disposable PostgreSQL and Redis, simulated outages, mocked GitHub and signed fixture data. Deployment ingress, other browsers and live GitHub remain unverified. The [NSS host advisory](THIRD_PARTY_COMPONENTS.md#https-browser-test-tools) remains open.

## Previous multi-tab checks

2027-01-02 for Prompt 28.

- Before the change, two concurrent expired writes produced competing refreshes (200 and 401) and just one project. Using the [HTTPS checks](EVALUATION_AND_HARDENING.md#local-https-sessions) with system Chromium, the final run passed all four cases, including simultaneous writes, logout waiting for rotation and a second account replacing the first. Repository reads finish before replay tests manipulate cookies. The existing [dashboard journey](EVALUATION_AND_HARDENING.md#browser-journey) passed separately.
- From backend, `uv run --locked --group browser pytest -q --tb=short` passed 133 and skipped 95. `SECURELEN_TEST_POSTGRES=1 uv run --locked --group browser pytest -q tests/test_api.py tests/test_security.py tests/test_health.py --tb=short` passed 12 including eight of those skips. With the five browser cases, 82 opt-in tests remained outside this run. All 14 frontend tests, lint, production build, Ruff lint and formatting, and lock validation passed.
- Verified active Chromium tabs sharing one profile on loopback. Suspended pages, other engines, deployment ingress and live GitHub remain outside this verification. The [NSS test host advisory](THIRD_PARTY_COMPONENTS.md#https-browser-test-tools) remains open.

## Previous HTTPS checks

2027-01-02 for Prompt 27.

- The [HTTPS session test](EVALUATION_AND_HARDENING.md#local-https-sessions) and [existing browser journey](EVALUATION_AND_HARDENING.md#browser-journey) each passed separately with system Chromium 156.0.8078.79, Playwright and disposable PostgreSQL and Redis. The first HTTPS run hit a Chromium error-page navigation race after the expected certificate rejection. Running that negative check last resolved it. The final test verified actual cookie submission during both rejected replays.
- From backend, `uv run --locked --group browser pytest -q --tb=short` passed 133 and skipped 91. `SECURELEN_TEST_POSTGRES=1 uv run --locked --group browser pytest -q tests/test_api.py tests/test_security.py tests/test_health.py --tb=short` passed 11, including seven of those skips. With the two browser tests, 82 opt-in cases remained outside this run. The lock check, Ruff lint and formatting, all 10 frontend tests, Biome and the production build passed.
- The HTTPS proxy was Vite preview on loopback. The complete Compose image layout, deployed TLS ingress, public certificate chain, live GitHub, and non-Chromium browser behavior remain unverified.

## Previous full-stack rehearsal

2027-01-01 for Prompt 26.

- `python3 scripts/rehearse_deployment.py --check` validated the standard rehearsal configuration. With 1.2 GB free and Docker VFS copying images per container, the concurrent run used a temporary local override. The backend Dockerfile export supplied shared read-only `/usr` and `/opt` mounts and a reduced image with the same user, working directory and application command. No production mounts or credentials were used. The checked-in script expects complete local images and rejects external storage.
- The first cold start exhausted the API health retries on two CPUs. With the startup grace period, all ten services ran together. nginx served the dashboard. The API rejected an unknown host and unauthenticated access. Registration, login and a project write passed. Each worker logged completion of its own diagnostic ID. Redis held the blue task across worker downtime. Beat published and the internal worker completed an idle dispatch. During a PostgreSQL outage, liveness returned 200 and readiness returned 503. Readiness and authenticated project retrieval recovered after restart. Both disposable Compose projects and the temporary runtime were removed.
- From backend, `uv run --locked --group browser pytest -q --tb=short` passed 133 and skipped 90. `SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_COMPOSE=1 uv run --locked --group browser pytest -q tests/test_deployment.py tests/test_health.py tests/test_security.py tests/test_api.py --tb=short` passed 23 including nine of those skips. The other 81 opt-in tests were outside this run. All 10 frontend tests, lint, build, Ruff checks, lock validation and discovery of 23 skills passed.
- Some probes timed out during CPU contention. Check startup and ongoing probe latency with complete images on the intended host. HTTPS, external integrations, real assessments, rollback and production deployment remain unverified.

## Previous deployment readiness checks

2027-01-01 for Prompt 25.

- From backend, `SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_COMPOSE=1 uv run --locked --group browser pytest -q tests/test_deployment.py tests/test_health.py tests/test_security.py tests/test_api.py --tb=short` passed all 22 cases. The initial restore rehearsal exposed database-level temporary table rights. Reapplying the ACL on the fresh destination passed the negative tests. The run exercised production cookies, API writes, worker delivery, migration replay, dump and restore with disposable PostgreSQL and Redis.
- `uv run --locked --group browser pytest -q --tb=short` passed 132 and skipped 90 opt-in tests. Nine of those skipped tests passed separately in the focused run. The other 81 opt-in tests were outside this run. All 10 frontend tests passed. Frontend lint and build, Ruff lint and formatting, lock check, development and deployment Compose rendering, 23 skills and CycloneDX generation (261 lockfile components) passed.
- Built both Docker images with a temporary CA bundle after npm rejected the build network's certificate chain. The first backend image failed Alembic discovery as a non-root user. Removing build-only metadata fixed it. Both final images passed `sh scripts/check-deployment-images.sh` with local tag overrides, including nginx query redaction and API readiness failure with dependencies absent.
- Docker's VFS storage driver left only 128 MB free during the backend image check. Images ran separately. The simultaneous Compose stack, TLS ingress, target storage quotas, worker recovery, live GitHub and production deployment remain unverified. See [release gates](DEPLOYMENT.md#6-release-gates).

## Previous dashboard checks

2026-12-31 for Prompt 24.

- Frontend `npm test` passed 10 tests. `npm run lint` and `npm run build` passed, including the locally bundled illustration. Checked desktop and mobile sign-in layouts in Chromium.
- From backend, `SECURELEN_CHROMIUM=/usr/bin/chromium SECURELEN_TEST_BROWSER=1 SECURELEN_TEST_POSTGRES=1 uv run --locked --group browser pytest -q --tb=short tests/test_browser.py tests/test_reporting.py` passed both tests. The 360 px finding details check initially exposed page overflow. The responsive records passed the final [journey](EVALUATION_AND_HARDENING.md#dashboard-usability-checks) with disposable services, mocked GitHub and signed fixtures.
- `uv run --locked --group browser pytest -q --tb=short` passed 123 tests and skipped 88 opt-in cases, including the two run separately above. The other 86 integration and CLI cases were outside this UI regression run. Ruff lint and formatting, uv lock check and discovery of 23 project skills passed. No screen-reader certification, live provider verification or deployment.

## Previous performance checks

2026-12-31 for Prompt 23.

- The [paired benchmark](PERFORMANCE_EVALUATION.md) ran with one warmup and nine measured repetitions at both sizes. All 66 CSV rows matched the two JSON results. A separate one-repeat CSV run reproduced all 33 small-corpus rows apart from repeat count, times and allocations. The original `benchmark_comparison.py` still selected a full fallback. All seven focused benchmark tests passed.
- From backend, `SECURELEN_CHROMIUM=/usr/bin/chromium SECURELEN_TEST_BROWSER=1 SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_SCANNER_ARTIFACTS=/tmp/sl07 uv run --locked --group browser pytest -q --tb=short --durations=0` passed 202 tests including Chromium and six pinned CLI controls. Rootless Docker encountered a local port collision starting Redis for the webhook module. Repeating with the same settings and `pytest -q --tb=short tests/test_webhooks.py` passed all nine affected tests. All 211 passed across two runs. Use your own Chromium path and verified artifact directory.
- All eight Vitest tests, frontend lint and build, uv lock check, Ruff lint and formatting, and discovery of 23 project skills passed. GitHub was mocked. No connected repository was scanned.

## Previous browser checks

2026-12-31 for Prompt 22.

- From backend, `SECURELEN_CHROMIUM=/usr/bin/chromium SECURELEN_TEST_BROWSER=1 SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_SCANNER_ARTIFACTS=/tmp/sl07 uv run --locked --group browser pytest -q --tb=short` passed 204 tests in one serial run. Substitute the installed Chromium path and verified artifact directory. The suite included the browser journey and six pinned CLI fixtures.
- The browser reproduced a retest result disappearing after refresh. The fix passed the focused journey and regression suite. Test coverage includes mocked OAuth, an actual Celery synchronization worker, signed synthetic full and incremental reviews, webhook redelivery, retest decisions, JSON downloads and account isolation. Live GitHub and deployed Compose routing remain unverified.
- All 8 Vitest tests, frontend lint and build, uv lock check, Ruff lint and format checks and discovery of 23 project skills passed. The runtime tree excludes Playwright. OSV advisory lookup for the browser test packages was blocked by the environment. See the [component register](THIRD_PARTY_COMPONENTS.md#browser-test-tools).

## Previous assessment checks

2026-12-31 for Prompt 21.

- From backend, `SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_SCANNER_ARTIFACTS=/tmp/sl07 uv run pytest -q --tb=short` passed all 203 tests in one serial run, including the six pinned CLI fixtures. Substitute your verified artifact directory. Earlier overlapping runs exhausted temporary Docker disk space. Run one suite at a time in this workspace.
- Ephemeral signatures, synthetic Git histories, mocked GitHub, disposable PostgreSQL and Redis, and Celery exercised full and incremental publication, legacy fallback, stale and altered evidence, cross-owner isolation and retest decisions. Live App delivery and external reviewer execution remain unverified.
- `uv lock --check`, Ruff lint and format checks, 8 frontend tests, Biome lint, production frontend build and discovery of 23 project skills passed.

## Previous GitHub verification checks

2026-12-31 for Prompt 20.

- From backend, `uv run python -m app.github.verify local` exited 1 because the GitHub App is unconfigured. No authenticated App request, live callback or live delivery was attempted.
- `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_github_verify.py tests/test_github.py tests/test_webhooks.py tests/test_sync.py tests/test_continuous.py tests/test_security.py` passed 47 tests. The targeted suite used mocked GitHub, signed synthetic pushes, local Git, disposable PostgreSQL and Redis, and Celery. The verifier matched the exact snapshot, rejected wrong identifiers and a disconnected grant, and confirmed a synthetic redelivery kept the same job.
- `uv lock --check`, Ruff lint and formatting, eight frontend tests, frontend lint, production frontend build and discovery of all 23 project skills passed. Prompt 20 used the focused backend suite.

## Previous dashboard checks

2026-12-31 for Prompt 19.

- Backend — `uv run pytest -q tests/test_health.py` passed both cases. `SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_SCANNER_ARTIFACTS=/tmp/sl07 uv run pytest -q` passed 187 tests with disposable services, mocked GitHub and the six pinned fixture CLI checks. Substitute your verified artifact directory. `uv lock --check`, Ruff lint and format checks passed.
- Frontend — `npm test` passed eight tests. `npm run lint` and `npm run build` passed.
- A temporary Chromium smoke test used Vite, Uvicorn, disposable PostgreSQL and Redis and a simulated GitHub OAuth redirect with mocked provider responses. It verified registration, login, project creation, installation and repository selection, consent reset on branch edits, connection to a non-default branch, queued status, report access and session restoration after reload. No worker fetched a live repository.
- The production-mode probe `python -m app.healthcheck` returned success against local Uvicorn with a hostname-only allowlist. Both Compose configurations validated with temporary settings. All 23 skills discovered. Container images, live GitHub, webhook ingress and automatic scanning on connected repositories remain unverified.

## Previous deployment checks

2026-12-31 for Prompt 18 (code unchanged since Prompt 17 full regression pass).

- Compose — `docker compose -f compose.yaml config -q` and `docker compose -f compose.production.yaml config -q` passed with inline placeholder values.
- SBOM — `python3 scripts/generate_sbom.py` emitted valid CycloneDX 1.5 JSON (`259` components from `backend/uv.lock` and `frontend/package-lock.json`).
- Tooling — `uv run ruff format --check ../scripts/generate_sbom.py`, `uv run ruff check ../scripts/generate_sbom.py`, and `uv lock --check` (61 packages) passed.
- Image builds (`docker compose -f compose.production.yaml build`) were deferred.
