# Deployment, operations, backup and rollback runbook

This guide covers reproducing a multi-service SecureLen deployment with [compose.production.yaml](../compose.production.yaml), [backend/Dockerfile](../backend/Dockerfile) and [frontend/Dockerfile](../frontend/Dockerfile). **Do not declare the deployment production-ready until every gate in the readiness checklist below is closed.**

## 1. Prepare environment and secrets

Copy `.env.example` to a private `.env` (`umask 077`, never commit it) and populate:

```sh
POSTGRES_PASSWORD="$(openssl rand -hex 32)"
REDIS_PASSWORD="$(openssl rand -hex 32)"
ALLOWED_HOSTS='["securelen.example.org"]'
ORIGINS='["https://securelen.example.org"]'
```

All optional subsystems remain **disabled by default**:

- GitHub App & push webhooks: follow [GITHUB_INTEGRATION.md](GITHUB_INTEGRATION.md)
- Signed assessment review & continuous push review: follow [FULL_ASSESSMENT.md](FULL_ASSESSMENT.md) and [CONTINUOUS_REVIEW.md](CONTINUOUS_REVIEW.md)
- Red Team review coordination: follow [RED_TEAM.md](RED_TEAM.md)
- Optional AI suggestions: follow [REMEDIATION.md](REMEDIATION.md)
- Authorized dynamic lab report imports: follow [DYNAMIC_ASSESSMENT.md](DYNAMIC_ASSESSMENT.md)

## 2. Validate, build, migrate and start

```sh
docker compose -f compose.production.yaml config -q
docker compose -f compose.production.yaml build
docker compose -f compose.production.yaml up -d --wait postgres redis
docker compose -f compose.production.yaml run --rm api alembic upgrade head
docker compose -f compose.production.yaml up -d
```

The container runs `python -m app.healthcheck` against the loopback liveness endpoint with the first configured allowed hostname. Supply a nonempty ALLOWED_HOSTS array of lowercase names without ports. Keep host validation enabled. For local ingress checks send an allowed Host header matching your configuration.

```sh
curl -fsS -H 'Host: securelen.example.org' http://127.0.0.1:8080/api/v1/health/live
curl -fsS -H 'Host: securelen.example.org' http://127.0.0.1:8080/api/v1/health/ready
```

Check worker queues: `securelen.internal`, `securelen.repositories`, `securelen.baseline`, `securelen.red` and `securelen.blue`, plus a **single** `beat` scheduler.

## 3. Backup and restoration

Create a timestamped logical backup of PostgreSQL:

```sh
docker compose -f compose.production.yaml exec -T postgres \
  pg_dump -U postgres -Fc securelen > "securelen-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Restore into a fresh, empty PostgreSQL 17 database:

```sh
docker compose -f compose.production.yaml exec -T postgres \
  pg_restore -U postgres -d securelen --clean --if-exists < securelen-backup.dump
```

Always test restores on a disposable database before relying on them. Back up private `syncdata` separately if repository caches must be preserved; caches can otherwise be resynchronized from GitHub.

## 4. Migration rollback

Inspect the current revision with `alembic current`. Migrations `45a122b1bf20`, `c8f412e9a301`, `d9a73b1c4e20` and `e1b52c7f9d40` intentionally **refuse to downgrade** if recorded webhook deliveries, Red Team reviews, linked remediations or dynamic imports exist. Archive and reconcile records before rolling back any populated database, and always take a backup first. Only run `alembic downgrade base` on disposable test databases.

## 5. Software Bill of Materials (SBOM)

Generate a CycloneDX 1.5 JSON SBOM directly from the committed lockfiles:

```sh
python3 scripts/generate_sbom.py > securelen-sbom.cdx.json
```

Re-run and archive alongside release artifacts, exact license notices and container image digests.

## 6. Production readiness checklist (open gates)

- [ ] Pin every base image in `backend/Dockerfile`, `frontend/Dockerfile` and `compose.production.yaml` by reviewed SHA-256 digest.
- [ ] Review Redis 7.4 RSALv2/SSPLv1 server license terms before redistribution or hosted service delivery.
- [ ] Provision restricted PostgreSQL application roles (deny `DELETE`/DDL at runtime) separate from migration credentials.
- [ ] Terminate TLS at a hardened reverse proxy in front of `frontend` and enforce ingress rate limiting and raw access log redaction.
- [ ] Provision a dedicated private quota-limited POSIX volume and verified sandbox/VM isolation for repository synchronization, import-graph parsing and any future automated scanner execution.
- [ ] Complete live private GitHub App + webhook delivery verification and multi-user RBAC before multi-tenant use.
- [ ] Keep live ZAP/Juice Shop dynamic execution disabled unless an isolated disposable lab with enforced egress rules is provisioned.
