# Controlled dynamic assessment (authorized lab report import)

Prompt 15 implements authorized, origin-contained **import of ZAP JSON lab reports** with explicit authorization windows, budgets and sanitized evidence. **Live dynamic execution is intentionally deferred** because no isolated, network-restricted disposable lab with verified resource quotas is provisioned in this environment. No outbound HTTP probe, ZAP process or Juice Shop container is run by SecureLen.

## Configuration

1. Apply migration `e1b52c7f9d40` from `backend` with `uv run alembic upgrade head`.
2. Set `DYNAMIC_IMPORT_ENABLED=true`, `DYNAMIC_POLICY_DIGEST` (64-char lowercase hex SHA-256), `DYNAMIC_ALLOWED_ORIGINS` (JSON array of canonical origins, e.g. `["http://lab.internal:3000"]`) and optional `DYNAMIC_MAX_WINDOW_MINUTES` (1–1440, default 60).
3. When disabled or unconfigured, import requests fail closed with HTTP `503`.

## Containment and sanitization gates

- `execution_mode` is locked to `LAB_REPORT_IMPORT` (both in Pydantic and via PostgreSQL check constraint). Live execution requests fail with `422`.
- `budgets.redirects_allowed` must be `false`, with explicit `max_requests` (1–50000) and `max_duration_seconds` (1–3600).
- `target_origin` must be canonical (`http`/`https`, lowercase host, no credentials, path, query, fragment or wildcard), must not be link-local/metadata (`169.254.169.254`, `metadata.google.internal`), and must appear in `DYNAMIC_ALLOWED_ORIGINS` (`403` otherwise).
- Authorization windows must be timezone-aware, currently active (`authorized_at <= now < expires_at`) and within `DYNAMIC_MAX_WINDOW_MINUTES` (`409` otherwise).
- Every ZAP `site.@name` and alert `instance.uri` must match the exact `target_origin` scheme, host and port (`422` otherwise, recording a `dynamic.lab_report_rejected` audit event).
- Raw HTTP request/response bodies, cookies, headers, query-string parameter values, `attack`, `evidence` and `otherinfo` are dropped. Only redacted alert metadata (`plugin_id`, `name`, `severity`, `confidence_label`, `cwe`, `method`, `path`, `param`, `instance_digest`) and `report_digest` are persisted.
- Imported dynamic records live in `dynamic_assessments` separately from static `scans` and `source_files` and never advance `RepositoryBranch.baseline_scan_id`.

## Limitations

- Live ZAP / Juice Shop execution remains deferred until an isolated disposable lab with enforced egress rules, pinned images/add-ons and quotas is approved and provisioned.
- HTTP request size limits in `SecurityMiddleware` cap direct API import payloads at 64 KiB; larger lab reports require a future private file-inbox worker path.
- Imported reports are treated as untrusted observations, not certified runtime coverage.
