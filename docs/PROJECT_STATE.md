# SecureLen project state

- **Current** — Prompt 06 completed locally. Waiting for the next instruction.
- **Last completed** — GitHub webhook integration, following the 06A architecture correction.
- **Next** — Prompt 07 only, [open-source scanner adapters](DEVELOPMENT_ROADMAP.md#remaining-prompts). Review the component and sandbox gates before execution.

## Working foundation

- 01–03 verified locally. React landing page, FastAPI identity and project ownership, SQLAlchemy and Alembic, PostgreSQL, Redis and Celery. See [setup](../README.md) and [API](API_DESIGN.md).
- 04 implemented with mocked GitHub App verification. 05 verified with local Git histories, disposable services and mocked authorization. Initial and manual jobs prepare exact snapshots. See [GitHub](GITHUB_INTEGRATION.md) and [synchronization](REPOSITORY_SYNC.md).
- 06 verified locally with signed synthetic pushes. [Webhook setup](GITHUB_INTEGRATION.md#push-webhooks) requires migration 45a122b1bf20, an API secret, one Beat scheduler and both worker queues. PostgreSQL holds replay protection and per-connection dispatches. GitHub access is mocked. No live delivery verified.
- 06A verified against the [audit](IMPLEMENTATION_AUDIT.md), [reuse strategy](OPEN_SOURCE_STRATEGY.md), [register](THIRD_PARTY_COMPONENTS.md), [adapter design](SCANNER_ARCHITECTURE.md) and six specialist skills. 07–18 pending. No scanner integration, published baseline, live findings or dashboard.

## Decisions and blockers

Retain the modular backend and workers. Synchronization cannot certify coverage. Preserve branch-specific trusted state and unassessed findings. See [branch semantics](ARCHITECTURE.md#branch-state-contract) and [MVP priorities](PROJECT_SCOPE.md#delivery-priorities).

Live private GitHub and webhook verification requires an authorized App, test repository, secrets and reachable HTTPS ingress. For 07, Semgrep CE, Gitleaks and OSV-Scanner still require verified pins, permitted rules and data, and isolated execution. Deployment resource limits, distributed storage locking and server license review remain open.

## Latest local checks

2026-12-30 for Prompt 06. From the repository root source `scripts/workspace-cache.sh` if needed.

- backend — `uv lock --check`, `uv run ruff check` and `uv run ruff format --check` passed. `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_webhooks.py` passed 9 tests. Same command without paths passed all 46 including the webhook subset and migration round trip. Uses disposable Docker services.
- frontend — `npm test` passed one test. `npm run lint` and `npm run build` passed.
- Root — `python scripts/check-skills.py` discovered all 23 repository skills with an isolated Codex home.
