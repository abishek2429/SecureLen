# SecureLen project state

- **Current and last completed** — Prompt 10 [change detection and impact review](CHANGE_IMPACT.md), verified locally.
- **Next** — Prompt 11 incremental orchestration. Account for the outstanding Prompt 08 dependency. Review inventories are advisory and cannot certify executed coverage.
- **Outstanding** — Prompt 08 remains partial. Signed evidence review and baseline publication are verified locally. Automatic scanner execution on connected repositories is not implemented. No production evidence producer or live GitHub assessment was verified.

## Working foundation

- 01–03 verified locally. React landing page, FastAPI identity and project ownership, SQLAlchemy and Alembic, PostgreSQL, Redis and Celery. See [setup](../README.md) and [API](API_DESIGN.md).
- 04 implemented with mocked GitHub App verification. 05 verified with local Git histories, disposable services and mocked authorization. Initial and manual jobs prepare exact snapshots. See [GitHub](GITHUB_INTEGRATION.md) and [synchronization](REPOSITORY_SYNC.md).
- 06 verified locally with signed synthetic pushes. [Webhook setup](GITHUB_INTEGRATION.md#push-webhooks) requires migration 45a122b1bf20, an API secret, one Beat scheduler and both worker queues. PostgreSQL holds replay protection and per-connection dispatches. GitHub access is mocked. No live delivery verified.
- 06A verified against the [audit](IMPLEMENTATION_AUDIT.md), [reuse strategy](OPEN_SOURCE_STRATEGY.md), [register](THIRD_PARTY_COMPONENTS.md), [adapter design](SCANNER_ARCHITECTURE.md) and six specialist skills.
- 07 verified [adapter contracts and CLI fixtures](SCANNER_ARCHITECTURE.md) for Semgrep CE 1.190.0, Gitleaks 8.30.1 and OSV-Scanner 2.8.1. Only the test suite has an executable runner. No dashboard.
- 08 adds [review of existing signed evidence](FULL_ASSESSMENT.md) after synchronization, a dedicated Celery queue, owner-only status and findings, and guarded branch publication. Configure migration f6c82112c982, reviewer public key, policy digest, private inbox and Beat. No signing key belongs in SecureLen.
- 09 adds migration b73e0126ca42 and a trusted operator command to prepare or query the synchronized revision and backfill an existing eligible baseline. It reuses the signed review and sync contracts without requiring automatic scanning. No graph operation advances trust. See [component pins](THIRD_PARTY_COMPONENTS.md#prompt-09-import-graph-dependencies) and [parser isolation requirements](SECURITY_MODEL.md#static-import-analysis).
- 10 adds an operator-only comparison between the trusted scan and synchronized head. Git supplies exact tree differences and NetworkX supplies import traversal. No new dependencies or migration. File-local review is opt-in by approved policy digest. No automatic job dispatch, scanner execution or trust updates.

## Decisions and blockers

Retain the modular backend and workers. Synchronization cannot certify coverage. Preserve branch-specific trusted state and unassessed findings. See [branch semantics](ARCHITECTURE.md#branch-state-contract) and [MVP priorities](PROJECT_SCOPE.md#delivery-priorities).

Live private GitHub and webhook verification requires an authorized App, test repository, secrets and reachable HTTPS ingress. Before operational use require appropriate content licenses, provenance checks, isolated execution with verified quotas and an authorized immutable snapshot resolver. Fixture inputs cannot be used as security policy. Gitleaks reports have partial coverage. Semgrep uses the experimental native CLI. OSV ran with synthetic local data only. Deployment resource limits, distributed storage locking and server license review remain open.

## Latest local checks

2026-12-31 for Prompt 10. From the repository root source `scripts/workspace-cache.sh` if needed.

- backend — `uv lock --check`, `uv run ruff check` and `uv run ruff format --check` passed. `uv run pytest -q tests/test_storage.py` passed six tests and `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_impact.py` passed 18. Local Git histories, synthetic signed reports, mocked GitHub and disposable services exercised branch comparison. The mixed-change fixture selected six of 20 supported source paths for review. No scanner recall or speedup was measured.
- Regression — `SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_SCANNER_ARTIFACTS=/tmp/sl07 uv run pytest -q` passed all 130 tests including the six [CLI lab cases](SCANNER_ARCHITECTURE.md#reproduce-the-six-cli-checks). Substitute the verified artifact directory on your machine.
- Additional local check — deleting one node of a synthetic 20,000-node import cycle returned all 19,999 survivors and triggered full review.
- frontend — `npm test` passed one test. `npm run lint` and `npm run build` passed.
- Root — `python scripts/check-skills.py` discovered all 23 repository skills with an isolated Codex home.
