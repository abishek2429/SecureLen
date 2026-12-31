# SecureLen project state

- **Current** — Prompt 08 partially implemented. Signed evidence review and baseline publication are verified locally.
- **Last completed** — Prompt 07 controlled CLI and adapter checks.
- **Outstanding** — Prompt 08's automatic scanner execution on connected repositories is not implemented. No production evidence producer or live GitHub assessment was verified. Prompt 09 has not started.

## Working foundation

- 01–03 verified locally. React landing page, FastAPI identity and project ownership, SQLAlchemy and Alembic, PostgreSQL, Redis and Celery. See [setup](../README.md) and [API](API_DESIGN.md).
- 04 implemented with mocked GitHub App verification. 05 verified with local Git histories, disposable services and mocked authorization. Initial and manual jobs prepare exact snapshots. See [GitHub](GITHUB_INTEGRATION.md) and [synchronization](REPOSITORY_SYNC.md).
- 06 verified locally with signed synthetic pushes. [Webhook setup](GITHUB_INTEGRATION.md#push-webhooks) requires migration 45a122b1bf20, an API secret, one Beat scheduler and both worker queues. PostgreSQL holds replay protection and per-connection dispatches. GitHub access is mocked. No live delivery verified.
- 06A verified against the [audit](IMPLEMENTATION_AUDIT.md), [reuse strategy](OPEN_SOURCE_STRATEGY.md), [register](THIRD_PARTY_COMPONENTS.md), [adapter design](SCANNER_ARCHITECTURE.md) and six specialist skills.
- 07 verified [adapter contracts and CLI fixtures](SCANNER_ARCHITECTURE.md) for Semgrep CE 1.190.0, Gitleaks 8.30.1 and OSV-Scanner 2.8.1. Only the test suite has an executable runner. No dashboard.
- 08 adds [review of existing signed evidence](FULL_ASSESSMENT.md) after synchronization, a dedicated Celery queue, owner-only status and findings, and guarded branch publication. Configure migration f6c82112c982, reviewer public key, policy digest, private inbox and Beat. No signing key belongs in SecureLen.

## Decisions and blockers

Retain the modular backend and workers. Synchronization cannot certify coverage. Preserve branch-specific trusted state and unassessed findings. See [branch semantics](ARCHITECTURE.md#branch-state-contract) and [MVP priorities](PROJECT_SCOPE.md#delivery-priorities).

Live private GitHub and webhook verification requires an authorized App, test repository, secrets and reachable HTTPS ingress. Before operational use require appropriate content licenses, provenance checks, isolated execution with verified quotas and an authorized immutable snapshot resolver. Fixture inputs cannot be used as security policy. Gitleaks reports have partial coverage. Semgrep uses the experimental native CLI. OSV ran with synthetic local data only. Deployment resource limits, distributed storage locking and server license review remain open.

## Latest local checks

2026-12-30 for Prompt 08. From the repository root source `scripts/workspace-cache.sh` if needed.

- backend — `uv lock --check`, `uv run ruff check` and `uv run ruff format --check` passed. `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_assessments.py` passed all 15 tests. With SECURELEN_TEST_SCANNER_ARTIFACTS set to the [lab inputs](SCANNER_ARCHITECTURE.md#reproduce-the-six-cli-checks), `SECURELEN_TEST_POSTGRES=1 uv run pytest -q` passed all 102, including six real CLI fixture cases. Assessment workflow tests used signed synthetic reports, mocked GitHub and disposable services.
- frontend — `npm test` passed one test. `npm run lint` and `npm run build` passed.
- Root — `python scripts/check-skills.py` discovered all 23 repository skills with an isolated Codex home.
