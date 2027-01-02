# SecureLen

SecureLen studies whether dependency-aware reassessment can reduce work while preserving security coverage. The [API](docs/API_DESIGN.md) and React 19 dashboard support accounts, projects, optional GitHub App connections, queued Git snapshots, signed push reviews, approval-gated Red Team coordination, Blue Team vulnerability management, offline remediation playbooks, scoped fix retests, authorized dynamic lab report imports and tenant-isolated reports. Automated scanner execution on connected repositories and live dynamic lab execution remain deferred.

Start with [current status](docs/PROJECT_STATE.md), the [user guide and demo script](docs/USER_GUIDE.md), [deployment runbook](docs/DEPLOYMENT.md), [academic report](docs/ACADEMIC_REPORT.md) and [evaluation & hardening](docs/EVALUATION_AND_HARDENING.md). See also the [implementation audit](docs/IMPLEMENTATION_AUDIT.md), [reuse decisions](docs/OPEN_SOURCE_STRATEGY.md), [component register](docs/THIRD_PARTY_COMPONENTS.md), [scanner design](docs/SCANNER_ARCHITECTURE.md) and [roadmap](docs/DEVELOPMENT_ROADMAP.md).

## Local setup

Use Python 3.12, uv, Node.js 24 and npm. Docker with Compose v2 is needed only for PostgreSQL and Redis. Run these commands from the repository root in a POSIX shell.
If your home directory is read-only, source the cache settings from the repository root in each terminal before installing dependencies or running checks. Both caches stay inside the ignored workspace directory.

```sh
. ./scripts/workspace-cache.sh
```

Install dependencies from the lockfiles.

```sh
(cd backend && uv sync --locked)
(cd frontend && npm ci)
```

For sign-in and project management, first [configure PostgreSQL and Redis](#configuration-and-optional-services) and apply the migrations. Then start each process in a separate terminal.

```sh
(cd backend && uv run uvicorn app.main:app --reload --no-access-log)
```

```sh
(cd frontend && npm run dev)
```

Open [SecureLen](http://localhost:5173). Run `curl -fsS http://127.0.0.1:8000/health` to expect `{"status":"ok"}`. This checks only API liveness.

## Configuration and optional services

The API reads LOG_LEVEL from the root .env with process environment taking precedence. Default INFO. Other values are DEBUG, WARNING, ERROR and CRITICAL. Uvicorn manages its own server logs. Vite proxies `/api/v1/` to the local API at `http://127.0.0.1:8000`. Use localhost consistently for the dashboard and GitHub callbacks so session cookies share a hostname. The frontend requires no variables. Never put secrets into client configuration.

For first-time Compose setup, generate two independent passwords locally with OpenSSL. The following preserves an existing .env. If starting from .env.example manually, fill both blank fields before startup.

```sh
if [ ! -e .env ]; then
  (umask 077
   printf 'POSTGRES_PASSWORD=%s\nREDIS_PASSWORD=%s\nLOG_LEVEL=INFO\n' \
     "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env)
fi
docker compose up -d --wait
docker compose ps
(cd backend && uv run alembic upgrade head)
```

PostgreSQL listens on 127.0.0.1 port 5432 (database securelen, bootstrap user postgres). Redis uses 127.0.0.1 port 6379. Down preserves the PostgreSQL volume. Editing .env cannot rotate an initialized database password.

## Deployment rehearsal

Use the [deployment runbook](docs/DEPLOYMENT.md) for isolated setup, migration and recovery. The deployment template now uses its own Compose project and three PostgreSQL roles. Keep the development database separate. The [local checks](docs/DEPLOYMENT.md#1-run-local-checks-first) test a fresh database, restricted API access and restoration without starting the production stack. After building the images, use the [disposable full-stack rehearsal](docs/DEPLOYMENT.md#disposable-full-stack-rehearsal) to verify proxy routing, scheduled dispatch, queue delivery and recovery together.

## Checks

```sh
(cd backend && uv run pytest && uv run ruff check && uv run ruff format --check)
(cd frontend && npm test && npm run lint && npm run build)
```

The [opt-in Chromium journey](docs/EVALUATION_AND_HARDENING.md#browser-journey) exercises the built dashboard, API, repository worker, signed reviews, retests and exports. It requires Docker and Playwright. It uses a local Git fixture and mocked GitHub, so no App credentials or running development servers are needed.

The [local HTTPS session check](docs/EVALUATION_AND_HARDENING.md#local-https-sessions) uses Linux Chromium, NSS `certutil` and a disposable CA. It exercises concurrent renewal, cross-tab sign-out, account replacement and host validation through a TLS proxy without changing machine trust settings.

Format with `uv run ruff format` in backend and `npm run format` in frontend.

Read the [scope](docs/PROJECT_SCOPE.md), [architecture](docs/ARCHITECTURE.md), [security model](docs/SECURITY_MODEL.md) and [roadmap](docs/DEVELOPMENT_ROADMAP.md).

## Proposed academic title

SecureLen — A Change-Aware Continuous Cybersecurity Assessment Framework Using Dependency-Aware Incremental Red and Blue Team Analysis

## Phase 3 API and worker

See [Database design](docs/DATABASE_DESIGN.md) for migration and retention details. From the repository root after creating .env and installing dependencies, run

```sh
docker compose up -d --wait
(cd backend && uv run alembic upgrade head)
(cd backend && SECURELEN_TEST_POSTGRES=1 uv run pytest -q)
```

The backend reads POSTGRES_PASSWORD and optional POSTGRES_HOST, POSTGRES_PORT, POSTGRES_USER and POSTGRES_DB from the environment or root .env. Defaults match the local Compose service. Override connection settings only for a separately provisioned database. The integration suite uses disposable PostgreSQL and Redis containers when explicitly enabled. Liveness remains independent of both services.

For full functionality leave both Compose services running after migration. In separate terminals from the repository root, start the API and worker.

```sh
(cd backend && uv run uvicorn app.main:app --reload --no-access-log)
(cd backend && uv run celery -A app.worker:worker worker --loglevel=INFO --concurrency=2 -Q securelen.internal)
```

Check [readiness](http://localhost:8000/api/v1/health/ready) and [interactive API docs](http://localhost:8000/docs). Send X-SecureLen with value 1 for all auth calls. Set REDIS_PASSWORD to the same value used by Compose. REDIS_HOST and REDIS_PORT default to 127.0.0.1 and 6379. For cookie, host, rate and timeout settings consult [API design](docs/API_DESIGN.md). Stop processes before running docker compose down.

## Phase 4 GitHub App

[Register and configure the optional GitHub App](docs/GITHUB_INTEGRATION.md) to discover repositories, verify access and configure monitored branches. Upgrade the database even when GitHub is disabled. Push delivery is optional.

## Phase 5 repository synchronization

Read [repository synchronization](docs/REPOSITORY_SYNC.md) before connecting a real repository. Connections now queue an initial retrieval. Configure the separate private storage volume and run the repositories worker in addition to the API. This worker retrieves authorized source and prepares commit snapshots only. No security assessment runs.

## Phase 6 GitHub push delivery

See [push webhook setup](docs/GITHUB_INTEGRATION.md#push-webhooks) for the secret, HTTPS endpoint, two worker queues, Celery Beat and recovery steps. Keep delivery disabled until configuration is complete. The [operator verification guide](docs/GITHUB_INTEGRATION.md#verify-a-designated-test-installation) covers offline configuration checks, read-only App metadata and matching an authorized push and redelivery to a synchronized snapshot.

## Phase 7 scanner adapter tests

The [scanner lab](docs/SCANNER_ARCHITECTURE.md#reproduce-the-six-cli-checks) runs pinned tools on inert local fixtures. Set SECURELEN_TEST_SCANNER_ARTIFACTS only for these opt-in checks. Ordinary tests cover the adapter contract without external binaries.

## Phase 8 evidence review

[Full assessment setup](docs/FULL_ASSESSMENT.md) covers migration f6c82112c982, the reviewer public key, policy digest, private report inbox and securelen.baseline worker. Review is opt-in. Owners can [check evidence receipts](docs/FULL_ASSESSMENT.md#evidence-receipts) before a fix retest. The existing GitHub integration remains usable with these settings blank.

## Phase 9 import graphs

[Build and query commit-specific import graphs](docs/IMPORT_GRAPHS.md) for the synchronized head and existing trusted baseline. Use migration b73e0126ca42 and the restricted operator command. Graph generation is on demand.

## Phase 10 change impact

From backend run `uv run python -m app.impact "$BRANCH_ID"` on the restricted worker after graph preparation. The [impact review guide](docs/CHANGE_IMPACT.md) explains the Git comparison, optional file-local policy digest, fallback reasons and private JSON format. This command only records file changes and proposes review inventories.

## Phase 11 continuous evidence review

[Push-triggered review](docs/CONTINUOUS_REVIEW.md) is disabled by default. It reuses the signed report inbox and baseline worker, checks unchanged file evidence against the trusted branch version and schedules periodic full refreshes. The reviewer supplies existing reports independently. No scanner runs on connected repositories.

## Prompts 12–18 platform guides

- [Red Team coordination](docs/RED_TEAM.md) — approval-gated static evidence review and import-graph candidate tracing (`securelen.red`).
- [Blue Team vulnerability management](docs/BLUE_TEAM.md) — coverage-aware lifecycle, priorities, offline OSV advisory IDs, remediations and one-way DefectDojo JSON export.
- [Remediation & fix verification](docs/REMEDIATION.md) — offline playbooks, opt-in grounded AI port and scoped offline retests.
- [Controlled dynamic assessment](docs/DYNAMIC_ASSESSMENT.md) — authorized ZAP lab report import (live execution deferred).
- [Evaluation & hardening](docs/EVALUATION_AND_HARDENING.md) — Prompt 17 audit fixes and `scripts/benchmark_comparison.py`.
- [Performance evaluation](docs/PERFORMANCE_EVALUATION.md) — paired Git histories, scope omissions, signed evidence costs and reproducible CSV data.
- [Deployment runbook](docs/DEPLOYMENT.md) — `compose.production.yaml`, Dockerfiles, backup, restore, rollback, SBOM (`scripts/generate_sbom.py`) and open production gates.
- [User guide & demo script](docs/USER_GUIDE.md) and [academic technical report](docs/ACADEMIC_REPORT.md).
