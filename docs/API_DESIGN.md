# SecureLen API v1

The HTTP contract lives under /api/v1. Breaking changes require another major version. The FastAPI factory composes thin routes in app/api.py, explicit Pydantic input and output models in schemas.py, account and project services, and request-scoped SQLAlchemy sessions. Services own transactions. Closing the session rolls back uncommitted work. Providers remain behind ports.py. The landing page remains independent.

## Contracts

Send JSON and use UTC ISO timestamps and UUID identifiers. Development OpenAPI, Swagger and ReDoc are at /openapi.json, /docs and /redoc. Production defaults to hiding all three. DOCS_ENABLED can override either default.

| Method and suffix | Credential | Body and result |
|---|---|---|
| POST /auth/register | Public | email, password, display_name → 201 profile |
| POST /auth/login | Public | email, password → 200 token and cookie |
| POST /auth/refresh | Refresh cookie | Empty → 200 replacement token and cookie |
| POST /auth/logout | Refresh cookie | Empty → 204 and cookie deletion |
| GET /users/me | Bearer | 200 profile with id, email, display_name, created_at |
| PATCH /users/me | Bearer | display_name → 200 profile |
| POST /projects | Bearer | name and optional description → 201 project |
| GET /projects | Bearer | 200 page of active projects |
| GET /projects/{project_id} | Bearer | 200 project with id, name, description, created_at |
| PATCH /projects/{project_id} | Bearer | name and/or description → 200 project |
| DELETE /projects/{project_id} | Bearer | 204 archival, name stays reserved |
| GET /health/live | Public | 200 process liveness, also available at /health |
| GET /health/ready | Public | 200 for reachable migrated PostgreSQL and Redis, else 503 |

Names are trimmed and limited to 1–120 characters. Descriptions accept up to 2,000 characters or null to clear. Unknown write fields are rejected. Pages return items, total, limit (default 20, range 1–100) and offset (default 0, maximum 1,000,000). Results sort by creation descending then ID ascending. Concurrent writes may shift offsets.

## Authentication and access

Every auth POST requires the custom header `X-SecureLen: 1`. Browser requests with Origin must match an explicit configured origin. Credentialed CORS preflight and SameSite Strict cookies protect cookie operations. Use the same site for client and API, include cookies with fetch credentials, keep the access token only in memory and send `Authorization: Bearer <access_token>` for protected resources. No persistent browser storage. Use localhost consistently instead of mixing hostnames.

Emails are lowercased. Passwords are 12–256 characters, hashed with Argon2id. Registration does not log in. Login and renewal return `access_token`, `token_type`, `expires_in` seconds and `session_id`. Random 256-bit bearer and refresh credentials are independently generated. PostgreSQL stores SHA-256 digests only. Access lasts at most ten minutes. Refresh is host-only, HttpOnly, path /api/v1/auth, Secure in production and valid for a fixed seven-day session. Serialize client renewals. A row lock makes rotation single-use and immediately invalidates both old credentials. Reuse fails with 401. A lost rotation response requires login again. Logout revokes that session only. Active status is checked on each authenticated lookup. Already authorized in-flight operations may finish. There is no JWT signing key, external identity, email verification, recovery or automated expired-session cleanup.

The session UUID stays stable across rotations and grants no access. A new document can restore with the refresh cookie alone and the required CSRF header. Once a client knows its session, it should send `X-SecureLen-Session: <session_id>` on refresh and logout. The server compares the optional UUID with the locked cookie session. Mismatch returns 401 without rotating, revoking or clearing the replacement cookie. An invalid UUID returns 422. This additive header remains optional for older clients.

The dashboard serializes login, refresh and logout with an exclusive Web Lock. A protected request may retry once under that lock only after a 401 with both the SecureLen `unauthorized` code and a `WWW-Authenticate: Bearer` challenge. The API rejects that request before executing the operation. It reuses a newer bearer obtained by the same tab or renews if needed. Each tab keeps a separate in-memory bearer, so switching between active tabs may require additional rotations and consume the shared authentication rate limit. Other tabs receive only a session UUID and login or logout signal. A matching logout or replacement login unmounts the old workspace. See [browser verification](EVALUATION_AND_HARDENING.md#local-https-sessions).

The projects.owned query scopes projects to authenticated owner and active state. Repository, scan, vulnerability and remediation access inherits that predicate via explicit joins. Future team membership belongs in that policy. Nonexistent, archived and foreign IDs return the same 404. Archive holds the row and all historical references. See [GitHub App routes](GITHUB_INTEGRATION.md) for repository and installation contracts. See [assessment review](#full-assessment-review) for scans and findings.

## Errors and operational controls

Application errors use this shape, with the same server-generated ID in X-Request-ID.

```json
{"code":"invalid_input","message":"Request validation failed","request_id":"<id>"}
```

400 invalid host, 401 invalid credentials, 403 origin/header denial, 404 missing resource, 405 unsupported method, 408 request timeout, 409 duplicate or integrity conflict, 413 oversized request, 422 invalid fields, 429 throttle, 500 unexpected failure, 503 dependency unavailable. CORS preflight failures and upstream transport errors can have different bodies.

On authentication throttling the server returns 429 with `Retry-After` in whole seconds, rounded up from the remaining Redis window. Other local one-minute limits default to a conservative 60 seconds. Credentialed CORS exposes this header and the bearer challenge. Preserve both at ingress. The dashboard accepts delay seconds and HTTP dates up to 24 hours ahead. Parallel reads using the same expired bearer share the renewal cooldown in that tab.

Each browser fetch has a 20-second timeout and rejects redirects. A dropped response, timeout, 5xx or unreadable success can leave a write committed. The dashboard never automatically resends it. Recovery controls recheck the session or fetch existing data. The countdown itself sends no traffic. See [interruption recovery](USER_GUIDE.md#recovering-from-an-interruption).

Requests are limited to 64 KiB (2 MiB for the push webhook) while reading and a 12-second cooperative deadline. Readiness has a four-second response budget. It queries the session table and pings Redis, without checking worker availability. Python timeouts cannot stop running synchronous work. Enforce TLS, connection limits, request buffering, hard deadlines, concurrency and trusted proxy addresses at ingress. Never trust arbitrary forwarded IP headers. Disable raw access logs and redact query strings and credentials upstream. Application logs record the route template, status, duration and request ID.

ENVIRONMENT=production enables Secure cookies and HSTS. Set ALLOWED_HOSTS to exact DNS names and ORIGINS to canonical HTTPS origins without trailing slashes (both JSON arrays). Production requires trusted private service networking, restricted database and Redis roles, encrypted transport and separate secret provisioning before exposure. Local Compose uses bootstrap privileges. The shared Redis throttle allows AUTH_LIMIT requests per client IP in a 60-second window across auth endpoints (default 20). It fails closed on Redis errors. Add gateway throttling for malformed traffic and distributed abuse. Protect registration against enumeration and abuse before public use.

## Background work

The worker accepts JSON from a trusted Redis broker. Restrict producers and worker credentials. Register explicit names and route only opaque job references. Queues use the securelen. prefix with internal, repositories, baseline, incremental, red, blue and reports suffixes. The internal diagnostic and [repository synchronization tasks](REPOSITORY_SYNC.md) are implemented. It sets securelen:diagnostic to ok for 30 seconds. No public dispatch endpoint or result backend. Use the local worker command in README and submit from backend with

```sh
uv run python -c 'from app.worker import worker; worker.tasks["securelen.diagnostic"].delay()'
uv run python -c 'from app.infrastructure import store; print(store().get("securelen:diagnostic"))'
```

Diagnostic retries transient Redis failures twice with backoff. Hard timeout TASK_TIMEOUT defaults to 120 seconds with soft timeout five seconds earlier. Use prefork for time limits. Future work must be idempotent across retries, validate ownership and job scope again, avoid sensitive task arguments and publish a baseline only after successful complete processing with a matching branch version. Worker failure must preserve the previous baseline.
See [synchronization API](REPOSITORY_SYNC.md#api) for asynchronous requests, job inspection, commits and inventories.

## GitHub push receiver

`POST /api/v1/integrations/github/webhook` authenticates with GitHub App HMAC instead of a browser session. Send application/json, X-Hub-Signature-256, X-GitHub-Delivery (UUID) and X-GitHub-Event. Branch pushes require installation.id, repository.id, repository.owner.id, ref, deleted and a 40-character lowercase hexadecimal after value. All zeros denotes deletion. Extra payload fields are discarded. Empty 202 covers queued, duplicate and ignored deliveries without revealing tenant information. Errors include 403 for signature rejection, 400 for invalid metadata or push input, 413 for oversize and 503 for unavailable configuration or database. See [delivery recovery](GITHUB_INTEGRATION.md#delivery-contract-and-recovery).

## Full assessment review

All endpoints require an active owner bearer session. Inaccessible resources return 404. See the [evidence contract](FULL_ASSESSMENT.md#evidence-contract). Reports are supplied independently of the API.

[Continuous reviews](CONTINUOUS_REVIEW.md) use these same endpoints. PUSH is provisionally FULL until reuse checks succeed. The scan exposes base_commit_id for incremental attempts. coverage_details may include baseline_scan, ancestry, changes (a count), graph availability and fallback codes. Per-tool carried counts are separate from fresh confirmed units. A failed full_review_required attempt can be followed by a distinct FULL_FALLBACK ID. Poll the history to locate that attempt. No HTTP evidence submission is supported.

| Method and path | Response |
|---|---|
| POST /api/v1/repositories/{repository_id}/scans | 202 for a new or matching pending FULL review. Only optional JSON field is branch, defaulting to the default branch. 409 if no eligible synchronized head or a PUSH attempt is pending, 503 if disabled. Ten requests per user per fixed minute |
| GET /api/v1/repositories/{repository_id}/scans | Newest attempts first |
| GET /api/v1/scans/{scan_id} | Revision and IDs, status, timestamps, duration, failure code, coverage and per-tool progress. review_ms measures report handling only |
| GET /api/v1/scans/{scan_id}/evidence | 200 with scan_id, [state](FULL_ASSESSMENT.md#evidence-receipts), receipt_digest, packet_digest, signer_digest and policy_digest. Digests are null until consistency is verified |
| GET /api/v1/scans/{scan_id}/findings | Occurrences with path, location, detector group, validation and optional severity. No report text. Check coverage even for empty lists |

Lists use limit 1–100 (default 20) and offset 0–100000 (default 0). GET /api/v1/repositories/{repository_id}/sync/status exposes each branch's baseline_scan_id separately from its observed and synchronized revisions.

## Red Team coordination

All endpoints require an active owner bearer session and `RED_TEAM_ENABLED=true` with a configured 64-hex `RED_TEAM_POLICY_DIGEST` for mutating requests/approvals (otherwise `503`). Foreign, archived and missing resources return `404`. See [Red Team workflow](RED_TEAM.md).

| Method and path | Response |
|---|---|
| POST /api/v1/red-team/reviews | 201 pending `PENDING_APPROVAL` review (`EVIDENCE_REVIEW` or `ENTRY_POINT_TRACE`) with bounded scope, policy digest, TTL and justification. Dynamic, network, egress and agent flags must be false |
| GET /api/v1/red-team/reviews | Paginated owner-scoped list; optional filters `repository_id`, `vulnerability_id`, `status` |
| GET /api/v1/red-team/reviews/{review_id} | Single review with `verdict`, `confidence`, `proof_strength`, `evidence_digest`, candidate `entry_points` and `trace_limitations` |
| POST /api/v1/red-team/reviews/{review_id}/approve | 200 `APPROVED` after rechecking policy, scope, expiry and active repository state; publishes opaque UUID to `securelen.red` after commit |
| POST /api/v1/red-team/reviews/{review_id}/deny | 200 `DENIED` with required `decision_note`; dispatches no task |
| POST /api/v1/red-team/reviews/{review_id}/cancel | 200 `CANCELLED` for `PENDING_APPROVAL` or `APPROVED` reviews |
| POST /api/v1/red-team/reviews/{review_id}/decision | 200 recorded verdict (`VERIFIED`, `REJECTED`, `SUSPECTED`, `INCONCLUSIVE`) bound to exact echoed `evidence_digest`. `VERIFIED` requires signed evidence |

## Blue Team vulnerability management

All endpoints require an active owner bearer session. Foreign, archived and missing resources return `404`. See [Blue Team workflow](BLUE_TEAM.md).

| Method and path | Response |
|---|---|
| GET /api/v1/blue-team/repositories/{repository_id}/findings | Paginated owner-scoped findings with deterministic `priority`, `priority_reasons`, `advisory`, commit SHAs and counts. Filters: `branch_id`, `status`, `severity`, `scanner` |
| GET /api/v1/blue-team/findings/{vulnerability_id} | Full finding detail with chronological occurrence timeline across commits, remediations and Red Team review summaries |
| POST /api/v1/blue-team/findings/{vulnerability_id}/status | Transition lifecycle state with required `rationale`. `RESOLVED` requires a complete, covering, non-limited `verification_scan_id` with zero observations (`409` otherwise) |
| POST /api/v1/blue-team/findings/{vulnerability_id}/remediations | 201 `PENDING` remediation optionally bound to an exact `occurrence_id` (deriving `scan_id` and `commit_id`), `priority` and validated `advisory_id` |
| POST /api/v1/blue-team/remediations/{remediation_id}/verify | Verify remediation against a complete covering scan (`VERIFIED` if absent, `FAILED` and reopen if still observed) |
| GET /api/v1/blue-team/repositories/{repository_id}/export/defectdojo | Read-only one-way JSON export isolated by `branch_id` and `tool` with `close_old_findings: false` (no outbound HTTP) |

## Remediation guidance and fix verification

All endpoints require an active owner bearer session. Foreign, archived and missing resources return `404`. See [remediation and verification](REMEDIATION.md).

| Method and path | Response |
|---|---|
| GET /api/v1/remediation/findings/{vulnerability_id}/guidance | 200 offline playbook guidance (`ai_used: false`). Works without AI configuration |
| POST /api/v1/remediation/findings/{vulnerability_id}/suggest | 201 `PENDING` `AI_ASSISTED` remediation (`auto_applied: false`) requiring `AI_REMEDIATION_ENABLED=true`, matching `policy_digest`, explicit `external_code_consent` for any `snippet`, redaction and grounded `evidence_references`. Default provider returns `503` |
| POST /api/v1/remediation/findings/{vulnerability_id}/verify | 200 offline scoped retest (`VERIFIED_FIXED`, `STILL_PRESENT`, `INCONCLUSIVE`) with explicit check flags (`ai_used: false`) |

## Dynamic assessment (lab report import)

All endpoints require an active owner bearer session. Live dynamic execution is deferred. Foreign, archived and missing resources return `404`. See [dynamic assessment](DYNAMIC_ASSESSMENT.md).

| Method and path | Response |
|---|---|
| POST /api/v1/dynamic/repositories/{repository_id}/imports | 201 sanitized `dynamic_assessments` record (`LAB_REPORT_IMPORT` only). Requires `DYNAMIC_IMPORT_ENABLED=true`, matching `policy_digest`, allowlisted `target_origin`, active window, `redirects_allowed: false` and origin-contained ZAP JSON (`503`/`403`/`409`/`422` fail-closed) |
| GET /api/v1/dynamic/repositories/{repository_id}/assessments | Paginated owner-scoped list of imported dynamic lab reports |
| GET /api/v1/dynamic/assessments/{assessment_id} | Single sanitized dynamic assessment record with explicit `limitations` |

## Reporting and dependency graph

All endpoints require an active owner bearer session. Foreign, archived and missing resources return `404`.

| Method and path | Response |
|---|---|
| GET /api/v1/reports/repositories/{repository_id}/summary | Tenant-isolated JSON report comparing `full` vs `incremental` scan buckets, findings by status/severity (keeping `severity_unknown` separate), branch state contract (`stale` flag), Red Team reviews, remediations, dynamic imports (`live_execution_status: "deferred"`) and explicit `limitations` |
| GET /api/v1/reports/repositories/{repository_id}/dependencies | Bounded persisted `ImportGraph` nodes and edges for a branch (`branch_id` optional, defaults to default branch). Max 200 nodes / 500 edges with `truncated`, `gaps` and explicit `available: false` reason when unprepared |





