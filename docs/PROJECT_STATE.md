# SecureLen project state

- **Current** — Prompt 11 partially implemented. [Continuous evidence review](CONTINUOUS_REVIEW.md) verified locally.
- **Last completed** — Prompt 10 [change detection and impact review](CHANGE_IMPACT.md).
- **Outstanding** — Prompts 08 and 11 lack automatic scanner execution on connected repositories. Signed evidence requires an external reviewer and graph preparation remains operator-triggered. No production evidence producer or live GitHub assessment was verified. Prompt 12 is next in sequence and has not started.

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

## Decisions and blockers

Retain the modular backend and workers. Synchronization cannot certify coverage. Preserve branch-specific trusted state and unassessed findings. See [branch semantics](ARCHITECTURE.md#branch-state-contract) and [MVP priorities](PROJECT_SCOPE.md#delivery-priorities).

Live private GitHub and webhook verification requires an authorized App, test repository, secrets and reachable HTTPS ingress. Before operational use require appropriate content licenses, provenance checks, isolated execution with verified quotas and an authorized immutable snapshot resolver. Fixture inputs cannot be used as security policy. Gitleaks reports have partial coverage. Semgrep uses the experimental native CLI. OSV ran with synthetic local data only. Deployment resource limits, distributed storage locking and server license review remain open.

## Latest local checks

2026-12-31 for Prompt 11. From the repository root source `scripts/workspace-cache.sh` if needed.

- Backend — `uv lock --check`, `uv run ruff check` and `uv run ruff format --check` passed. With SECURELEN_TEST_POSTGRES=1, `uv run pytest -q tests/test_assessments.py` passed 15 tests and `uv run pytest -q tests/test_continuous.py` passed 11. Each of two consecutive synthetic incremental reviews verified four fresh and 16 carried file-local units with fresh snapshot and dependency evidence. No speed or scanner recall comparison was performed.
- The workflow tests used signed synthetic deliveries and reports, mocked GitHub, local Git and disposable services. No live scanner execution on a connected repository.
- Regression — `SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_SCANNER_ARTIFACTS=/tmp/sl07 uv run pytest -q` passed all 141 tests including six [CLI lab cases](SCANNER_ARCHITECTURE.md#reproduce-the-six-cli-checks). Substitute the verified artifact directory on your machine.
- frontend — `npm test` passed one test. `npm run lint` and `npm run build` passed.
- Root — `python scripts/check-skills.py` discovered all 23 repository skills with an isolated Codex home.
