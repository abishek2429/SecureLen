# SecureLen

An academic project exploring continuous security assessment as code changes. Phase 1 includes a React landing page, a FastAPI liveness endpoint and optional local data services.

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

Start each process in a separate terminal.

```sh
(cd backend && uv run uvicorn app.main:app --reload)
```

```sh
(cd frontend && npm run dev)
```

Open [SecureLen](http://localhost:5173). Run `curl -fsS http://127.0.0.1:8000/health` to expect `{"status":"ok"}`. This checks only API liveness.

## Configuration and optional services

The API reads LOG_LEVEL from the root .env with process environment taking precedence. Default INFO. Other values are DEBUG, WARNING, ERROR and CRITICAL. Uvicorn manages its own server logs. The frontend requires no variables. Never put secrets into client configuration.

For first-time Compose setup, generate two independent passwords locally with OpenSSL. The following preserves an existing .env. If starting from .env.example manually, fill both blank fields before startup.

```sh
if [ ! -e .env ]; then
  (umask 077
   printf 'POSTGRES_PASSWORD=%s\nREDIS_PASSWORD=%s\nLOG_LEVEL=INFO\n' \
     "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env)
fi
docker compose up -d --wait
docker compose ps
docker compose down
```

PostgreSQL listens on 127.0.0.1 port 5432 (database securelen, bootstrap user postgres). Redis uses 127.0.0.1 port 6379. Down preserves the PostgreSQL volume. Editing .env cannot rotate an initialized database password.

## Checks

```sh
(cd backend && uv run pytest && uv run ruff check && uv run ruff format --check)
(cd frontend && npm test && npm run lint && npm run build)
```

Format with `uv run ruff format` in backend and `npm run format` in frontend.

Read the [scope](docs/PROJECT_SCOPE.md), [architecture](docs/ARCHITECTURE.md), [security model](docs/SECURITY_MODEL.md) and [roadmap](docs/DEVELOPMENT_ROADMAP.md).

## Original research vision

AN AUTONOMOUS MULTI-AGENT PURPLE TEAMING AND SELF-HEALING CYBER DEFENSE FRAMEWORK

## Phase 2 persistence

See [Database design](docs/DATABASE_DESIGN.md) for migration and retention details. From the repository root after creating .env and installing dependencies, run

```sh
docker compose up -d --wait postgres
(cd backend && uv run alembic upgrade head)
(cd backend && SECURELEN_TEST_POSTGRES=1 uv run pytest -q)
```

The backend reads POSTGRES_PASSWORD and optional POSTGRES_HOST, POSTGRES_PORT, POSTGRES_USER and POSTGRES_DB from the environment or root .env. Defaults match the local Compose service. Override connection settings only for a separately provisioned database. Tests skip PostgreSQL unless explicitly enabled and use their own disposable Docker instance. Health remains independent of the database.
