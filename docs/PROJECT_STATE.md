# SecureLen project state

- **Current** — Prompt 16 implemented. React dashboard, dependency visualization and tenant-isolated reporting verified locally.
- **Last completed** — Prompt 16 complete frontend, dashboard, dependency visualization and reporting.
- **Outstanding** — Prompts 08 and 11 lack automatic scanner execution on connected repositories. Signed evidence requires an external reviewer and graph preparation remains operator-triggered. No production evidence producer or live GitHub assessment was verified. Prompt 12 uses a single-owner model pending future team RBAC, and broker publishing was mocked in tests. Prompt 13 uses offline advisory ID linking only and a JSON-only one-way DefectDojo export payload. Prompt 14 uses `UnavailableProvider` by default (tests inject a fake `IntelligenceProvider`). Prompt 15 defers live ZAP/Juice Shop execution until an isolated disposable lab is provisioned. Prompt 16 was verified via SSR tests, Biome lint and production build (no live browser E2E yet). Prompt 17 is next in sequence and has not started.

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

## Decisions and blockers

Retain the modular backend and workers. Synchronization cannot certify coverage. Preserve branch-specific trusted state and unassessed findings. See [branch semantics](ARCHITECTURE.md#branch-state-contract) and [MVP priorities](PROJECT_SCOPE.md#delivery-priorities).

Live private GitHub and webhook verification requires an authorized App, test repository, secrets and reachable HTTPS ingress. Before operational use require appropriate content licenses, provenance checks, isolated execution with verified quotas and an authorized immutable snapshot resolver. Fixture inputs cannot be used as security policy. Gitleaks reports have partial coverage. Semgrep uses the experimental native CLI. OSV ran with synthetic local data only. Deployment resource limits, distributed storage locking and server license review remain open.

## Latest local checks

2026-12-31 for Prompt 16.

- Backend — `uv lock --check` resolved 61 packages. `uv run ruff format --check` and `uv run ruff check` passed (90 files).
- Regression — `SECURELEN_TEST_POSTGRES=1 uv run pytest -q` passed 179 tests, 6 skipped in 187.48s (includes `tests/test_reporting.py`). The 6 skipped cases are the opt-in CLI lab checks (`SECURELEN_TEST_SCANNER_ARTIFACTS` was not configured on this VM).
- Frontend — `npm run lint` (Biome: 14 files, 0 errors), `npm test` (Vitest: 4 passed), and `npm run build` (`tsc && vite build`, 80.48 kB gzipped JS) all passed.
- Interactive live browser E2E testing against a running full stack remains part of Prompt 17.
