# Implementation audit · Prompt 06A

Scope is Dev at cdbc6c6, checked 2026-12-30. Prompt numbers indicate requests, not evidence of delivery. No application or database change is needed to record these decisions.

| Phase / evidence | Classification | Decision |
|---|---|---|
| 01 backend/app/main.py, config.py, frontend/src, Compose | KEEP | FastAPI factory and liveness, Vite landing page, local PostgreSQL and Redis work. No dashboard or integration UI |
| 02 models.py, database.py and four Alembic revisions through 16342bd99483 | KEEP | UUID ownership, scoped references, commit ancestry, branch versioning, scan and finding history, synchronization records. Generated eligibility enforces completed/complete flags, not the truth of coverage |
| 03 accounts.py, projects.py, api.py, security.py | KEEP | Argon2id, digested rotating opaque sessions, browser guards, scoped ownership and archival. No reason to migrate identity providers. Preserve rotation and concurrent refresh tests |
| 03 worker.py, infrastructure.py | REUSE | JSON tasks, diagnostic and repository queues, Redis throttles and bounded health checks. Assessment queue names alone are not workers implementing assessments |
| 04 github/config.py, credentials.py, provider.py, service.py | REUSE | PKCE and one-time browser state, encrypted user grants, scoped installation tokens and admin checks. Keep thin GitHub boundary |
| 04 GitHub HTTP transport | REPLACE CANDIDATE | Compare supported SDK pagination and error mapping only if maintenance cost rises. Migration risks redirect handling, scope checks, bounded retries and mockability. Require parity under existing contract tests before changing |
| 05 sync/git.py, snapshots.py, storage.py | REUSE | Git supplies object operations. Preserve restricted subprocess environment, raw blob handling, reader leases, quotas and explicit limitations. A generic checkout library could restore filters and weaken isolation |
| 05 sync/engine.py, jobs.py and github/service.py | SIMPLIFY | Extract common authorization decisions and failure-to-lifecycle mapping when the next consumer needs them. Preserve worker-time rechecks, row locks and stale publication tests. Keep orchestration out of routes |
| 06 models.WebhookEvent and tests/test_database.py | INCOMPLETE | Unique provider delivery record and duplicate rejection only. No webhook route, raw-body signature verification, event dispatch, secret configuration or delivery-to-job tests. The synchronization API is manual or connection-driven |
| Future ports.py, Scan, CodeRelationship, Vulnerability | INCOMPLETE | A collect protocol and storage structures exist. No scanner adapter, report importer, baseline publisher, parser, graph builder or impact workflow |
| Live GitHub and deployment | BLOCKED | No dedicated App, authorized live test repository or stable ingress supplied. Remote private transport, hard resource enforcement, production roles and cross-host locking remain unverified |

## Verification

- uv lock --check resolved 57 packages. Ruff lint and format checks passed on 39 files. Targeted security and storage tests passed 8/8. SECURELEN_TEST_POSTGRES=1 uv run pytest -q passed 37/37 in 22.27 seconds. Includes disposable PostgreSQL and Redis, migrations, Celery delivery, real synthetic Git histories and mocked GitHub. No live webhook traffic or security tool execution.
- npm test passed 1/1. Biome passed on eight files. TypeScript and Vite build passed. These establish a working landing page, not dashboard coverage.
- Checked pyproject.toml, uv.lock, package.json, package-lock.json and Compose tags. Locked dependency resolution is useful but does not verify transitive rights or release provenance. Redis 7.4 server terms and image pins need a deployment decision. No runtime dependency changes.
- Existing local secure-code-review, threat-modeling, gh-fix-ci and gh-address-comments were present. Codex CLI discovery with a temporary writable home exposed skill-creator and openai-docs. Exact security-best-practices and security-threat-model names were not discovered. The managed home was read-only. No extra skills or servers were installed globally.

## Priority and gates

The original audit recommended 07 directly. The [current sequence](PROJECT_STATE.md) first completes 06. Then proceed to **07 adapter development** with deterministic reports and isolation tests. Gate live use on artifact provenance, rights to each content set and an approved sandbox. Resolve 06 with authenticated delivery, replay safety, branch/installation authorization and retry tests. Do not enable webhook delivery yet. Future workers must distinguish synchronization from assessment. A limited snapshot, failed adapter or omitted finding cannot certify a baseline or resolution. Keep PostgreSQL authoritative. Do not rewrite working modules to satisfy a tool preference.
