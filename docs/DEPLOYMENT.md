# Deployment readiness and recovery

The [Compose template](../compose.production.yaml) targets a **dedicated, single-host installation**. It is a starting point for a private rehearsal. Release approval, TLS and external services are separate decisions. Use a trusted Docker daemon. Anyone controlling it can inspect container environments, data and logs.

## 1. Run local checks first

With the [locked development environments](../README.md#local-setup), Docker and Compose v2, run from the repository root.

```sh
cd backend
SECURELEN_TEST_POSTGRES=1 SECURELEN_TEST_COMPOSE=1 \
  uv run --locked pytest -q tests/test_deployment.py tests/test_health.py tests/test_security.py tests/test_api.py
```

The template test renders Compose privately with generated credentials. The database rehearsal uses disposable PostgreSQL and Redis containers. It exercises role creation, repeatable migrations, readiness, account and project writes, a custom-format dump, a restore to a different database and denied privileges on both databases. It does not start the production stack or use an existing database.

Run the [local HTTPS session check](EVALUATION_AND_HARDENING.md#local-https-sessions) to verify cookie renewal and logout in Chromium. The test uses an isolated loopback proxy. Verify the deployed ingress independently.

## 2. Prepare a separate configuration

Keep development and production databases separate. The template uses the project name `securelen-production`. Never override it with an existing project name. An older template may share a volume with development. Identify its owner and back it up before planning a migration. **Do not initialize an existing cluster.**

For a local rehearsal create a new private file outside the checkout. Replace the example hostname and origin with the hostname seen by the API and the exact browser origin. Use lowercase hostnames without ports in `ALLOWED_HOSTS` and canonical HTTPS origins without a trailing slash in `ORIGINS`. The application rejects empty production allowlists.

```sh
umask 077
export SECURELEN_ENV="$(mktemp)"
{
  for key in POSTGRES_ADMIN_PASSWORD POSTGRES_MIGRATION_PASSWORD POSTGRES_PASSWORD REDIS_PASSWORD; do
    printf '%s=%s\n' "$key" "$(openssl rand -hex 32)"
  done
  printf '%s\n' 'ALLOWED_HOSTS=["securelen.example.org"]' 'ORIGINS=["https://securelen.example.org"]'
} > "$SECURELEN_ENV"
```

Use a secret manager for durable credentials. Preserve them across restarts. Shell variables override the env file, so use a clean shell and unset conflicting Compose project, profile and password variables. Keep rendered output private and use `config -q`. Changing the env file alone does not rotate database passwords on an existing cluster.

- `postgres` initializes the database. The bootstrap job requires administrator, migration and runtime passwords. These three values must be distinct and at least 24 characters long. The job creates SCRAM verifiers with libpq and refuses a nonempty public schema or existing roles.
- `securelen_migrator` owns the application schema objects. Only the one-off migration service receives its password after bootstrap. Run it for every schema upgrade. It applies Alembic head and grants table access to the runtime role.
- `securelen_runtime` is the only database identity in the API, workers and scheduler. It can read, insert and update mapped records. It cannot modify Alembic state, change audit rows, delete records or create tables. Ownership checks still belong to the application. The role is shared across application services.
- The core template explicitly disables GitHub, continuous review, Red Team coordination, AI and dynamic imports. Setting a development flag in an env file cannot provision those capabilities. Enabling them requires a reviewed override with only the credentials, signed evidence mounts, controls and destinations each process needs. See [GitHub](GITHUB_INTEGRATION.md), [review](FULL_ASSESSMENT.md), [Red Team](RED_TEAM.md), [remediation](REMEDIATION.md) and [dynamic imports](DYNAMIC_ASSESSMENT.md).

## 3. Validate and build

Run from the repository root. Use BuildKit and a Docker network that can reach approved registries, Debian, PyPI and npm. The base references use registry index digests. Review changes in the [component register](THIRD_PARTY_COMPONENTS.md#deployment-build-inputs) before refreshing them. Debian packages and final image IDs still depend on the build environment.

```sh
securelen_compose() {
  docker compose --env-file "${SECURELEN_ENV:?Set SECURELEN_ENV}" -f compose.production.yaml "$@"
}
securelen_compose --profile setup config -q
securelen_compose build api frontend
```

The API, setup jobs, workers and Beat share one local backend image. If the build network uses a private CA, supply a trusted PEM bundle including the public roots as a temporary BuildKit secret. For example, with the default project name, these commands replace the Compose build step.

```sh
docker build --secret id=build_ca,src="$CA_BUNDLE" -t securelen-production-backend:local ./backend
docker build --secret id=build_ca,src="$CA_BUNDLE" -t securelen-production-frontend ./frontend
```

Keep TLS verification enabled. The optional bundle is mounted only during dependency downloads. Verify runtime trust and network policy separately.

Run the image checks with Docker and OpenSSL before starting any services.

```sh
sh scripts/check-deployment-images.sh
```

The script uses the default local tags above. Set `BACKEND_IMAGE` and `FRONTEND_IMAGE` for other tags. It starts each image separately with no external network, a read-only root filesystem, fresh credentials and disposable storage. It checks non-root execution, Alembic discovery, private snapshot storage, liveness, host rejection, readiness failure without dependencies, static delivery and nginx query redaction. The full-stack rehearsal below checks the connected services.

### Disposable full-stack rehearsal

Use a trusted local Docker default context with Compose 2.24.4 or later (for `!override`), Python 3.12 and sufficient space for ten concurrent services. Build the two local tags above first. Fetch the pinned database and broker images once if missing. The checks themselves never pull or build. Use a local disposable host with no untrusted clients on the loopback interface. The optional integrations stay disabled.

```sh
securelen_compose pull postgres redis
python3 scripts/rehearse_deployment.py --check
python3 scripts/rehearse_deployment.py
```

The script ignores the operator env file and application settings. It selects the local default Docker context, generates fresh credentials and prints a random `securelen-rehearsal-…` project name. The configuration check rejects external volumes, bind mounts and additional published ports. The full run uses an ephemeral loopback port for nginx. It creates a fresh database and runs both setup jobs before starting the services.

- Request the dashboard and API through nginx. Check the unapproved host and anonymous project request are rejected, then register, sign in and create a disposable project. Only synthetic credentials cross this loopback HTTP connection. Checking cookie flags here does not verify HTTPS browser behavior.
- Stop the blue worker and publish a uniquely identified diagnostic to each configured worker queue. Verify one pending blue task in Redis. Restart the worker and match the task IDs to successful completion in each worker's logs. Check Beat publishing and completion of the scheduled dispatcher on an empty database of webhook events. No webhook delivery or external repository access occurs.
- Stop PostgreSQL, require liveness 200 and readiness 503, then restart it. Require readiness 200 and the same authenticated project. This tests reconnection and retained data. Test backup recovery separately below.

Normal exit and handled failures remove only the random rehearsal project's containers, networks and volumes. If interrupted, inspect the printed project with `docker compose ls -a` and Docker's `com.docker.compose.project` label before cleanup. Never run a volume cleanup against a persistent project. Keep diagnostics private. A failure leaves the corresponding release check open.

## 4. Rehearse startup on an authorized isolated host

```sh
securelen_compose up -d --wait postgres redis
# Once only on a fresh database
securelen_compose run --rm bootstrap
# Before starting the API and every subsequent schema upgrade
securelen_compose run --rm migrate
securelen_compose up -d --no-build --wait
securelen_compose ps
curl -fsS -H 'Host: securelen.example.org' http://127.0.0.1:8080/api/v1/health/live
curl -fsS -H 'Host: securelen.example.org' http://127.0.0.1:8080/api/v1/health/ready
```

Only the frontend publishes a loopback port. The UI needs HTTPS ingress for secure session cookies. On cold starts, the API health check allows 150 seconds for concurrent application and worker imports. A successful probe can admit traffic immediately. The per-probe timeout remains five seconds, and nginx waits for readiness. The API container runs `python -m app.healthcheck --ready` against loopback with the first allowed host. Readiness checks the authentication table and Redis. Plain `python -m app.healthcheck` checks process liveness only. Neither checks worker delivery or migration head. Verify `securelen.internal`, `securelen.repositories`, `securelen.baseline`, `securelen.red` and `securelen.blue` separately and run one Beat scheduler.

The API and workers have internal networks only. The repository and baseline workers share a private POSIX volume at `/var/lib/securelen/sync`. A fresh volume inherits the image directory's ownership and mode 0700. Verify UID, mode, quota and flock semantics before use. The path must be outside the application tree. No untrusted processing is authorized by this template. A Docker container alone is insufficient isolation.

## 5. Backup, restore and rollback

Use restricted storage outside the repository. Encrypt backups, retain the role definitions and separate secret material, and test recovery before changing an existing installation. A logical database dump does not contain cluster roles. Reconcile pending messages before resuming workers. Back up private snapshots and reviewer material separately where required.

```sh
umask 077
archive="${PRIVATE_BACKUP_DIR:?Set a private directory}/securelen-$(date -u +%Y%m%dT%H%M%SZ).dump"
securelen_compose exec -T postgres pg_dump -U postgres -Fc securelen > "$archive"
securelen_compose exec -T postgres pg_restore --list < "$archive" > /dev/null
```

Restore **only a trusted archive into a new disposable database** on a test cluster with the same roles. Stop on any failure. A pre-created destination retains its own database-level privileges, so reapply the restrictions explicitly. Verify the expected revision, records, role grants and denied operations before considering a cutover.

```sh
securelen_compose exec -T postgres createdb -U postgres securelen_restore &&
securelen_compose exec -T postgres pg_restore --exit-on-error --single-transaction -U postgres -d securelen_restore < "$archive" &&
securelen_compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U postgres -d securelen_restore \
  -c 'REVOKE CREATE, TEMPORARY ON DATABASE securelen_restore FROM PUBLIC' \
  -c 'SELECT version_num FROM alembic_version'
```

Keep the previous image digests and an independently recoverable backup. Stop writers before rollback. Check compatibility with `securelen_compose run --rm migrate alembic current`. Revert images only with a compatible schema. Otherwise restore separately and reconcile intervening writes. Revisions `45a122b1bf20`, `c8f412e9a301`, `d9a73b1c4e20` and `e1b52c7f9d40` guard populated history. Never force a downgrade or remove persistent volumes as a rollback procedure.

## 6. Release gates

Generate the lockfile inventory with `python3 scripts/generate_sbom.py > securelen-sbom.cdx.json`. Archive the CycloneDX inventory alongside exact deployed images, OS packages, signatures, licenses and notices. The lockfiles alone do not enumerate image contents.

- [ ] Verify final image provenance, advisories, package licenses and Redis 7.4 RSALv2/SSPLv1 obligations for the intended use.
- [ ] Rehearse the complete stack, worker delivery, rollback and encrypted recovery on the target host. Verify effective DB privileges, role rotation, storage protections and quotas.
- [ ] Provision TLS, ingress rate limits and redacted logging. The bundled nginx suppresses raw request logs, drops forwarding headers and preserves the request hostname. The API sees a shared proxy address. Enforce per-client limits at trusted ingress and keep query strings out of every upstream log.
- [ ] Verify the authorized GitHub App, webhook delivery, egress restrictions and tenant access model before multi-tenant use.
- [ ] Verify separate sandbox or VM isolation before handling hostile input. Keep automatic scanner execution and live dynamic testing deferred.
