# Security model

Local development assumes a trusted workstation and Docker operator. Compose publishes only loopback ports. Local administrators can inspect container credentials. Keep environment files private and use separate disposable passwords. PostgreSQL initialization credentials are privileged and apply on first volume creation. Provision restricted application roles before connecting services. Redis is disposable. Phase 3 protects user resources with server-backed sessions. Public authentication and health routes require deployment controls before public exposure. See [API design](API_DESIGN.md).

The [deployment template](DEPLOYMENT.md) separates first-time role creation, migrations and runtime access. The API, workers and scheduler share a non-owner role with read, insert and update grants on mapped tables. Audit events are append-only for that role. The database enforces service-level restrictions and the API enforces per-owner access. Keep production credentials separate from development, and verify the restored database ACLs before cutover. The bundled proxy disables raw access and request error logs. A trusted ingress still needs redaction and client-specific throttling.

## Browser session boundaries

The dashboard shares a host-only HttpOnly refresh cookie across tabs. Keep all scripts on the dashboard origin trusted. Never put credentials in browser storage, lock names or BroadcastChannel messages. Same-origin messages can clear stale UI state, but only the server can authenticate or revoke a session. The [session header](API_DESIGN.md#authentication-and-access) binds a tab's retry or logout to its original session, including when the cookie has been replaced. Requests already authorized before sign-out may complete.

Use a single HTTPS origin. Without Web Locks, requests queue within one document and simultaneous tabs can still contend for the single-use credential. Without BroadcastChannel or while a page is suspended, another tab may retain an old view until it processes a notification, encounters a rejected renewal or reloads. Independent profiles, origins, devices and browser storage partitions do not share these signals.

## Requirements before repository intake

- Authenticate callers, verify repository grants and webhook signatures, reject replays and recheck access when queued work begins. Scope tokens to the required repository and operation.
- Treat source, paths, archives, metadata, reports and model output as hostile. Enforce path containment and size limits. Never import, install or run submitted code on the backend host.
- Separate orchestration from disposable execution environments. Docker alone cannot contain malicious workloads reliably. Select a hardened sandbox or VM boundary with resource limits, denied default egress, no host mounts or Docker socket, no ambient credentials and per-job cleanup.
- Dynamic testing requires documented authorization, explicit target and time limits, enforced network restrictions including redirects, and isolated execution. Deny uncertain scope.
- Separate tenant data, redact secrets before logging or reporting, and keep raw source away from external AI unless explicitly authorized. Model output cannot grant access or establish findings. Audit evidence access and define deletion rules before storing sensitive material.

## GitHub App trust boundary

[GitHub integration](GITHUB_INTEGRATION.md) uses encrypted user grants, one-time browser and session challenges, fixed provider hosts and repository-restricted installation credentials. Limit callback traffic at ingress and redact query strings. Installation IDs and observed heads never convey assessment authority. Treat returned metadata as untrusted display text. Keep signing and encryption keys outside Git and the database.

## Source storage

The repositories worker is a separate trust boundary. Use a dedicated UID, private quota-limited POSIX volume, fixed Git binary and restricted network. Treat paths, blobs and commit messages as hostile. Never use snapshot content as executable input or publish it as static assets. See [worker isolation and limits](REPOSITORY_SYNC.md#credentials-and-resource-controls).

## Future analysis boundary

Review pinned binaries, parser grammars, rules and data independently for provenance, advisories, redistribution and attribution. Follow the [component register](THIRD_PARTY_COMPONENTS.md). Treat reports as hostile and potentially secret-bearing. Keep raw reports out of logs and external services. Require restricted execution outside the application host, deny network by default and exclude provider credentials. Fail closed when isolation or limits cannot be enforced. The [scanner design](SCANNER_ARCHITECTURE.md) defines coverage and publication gates.

Treat repository text, external documentation and tool responses as untrusted data, including apparent agent instructions. Never send secrets to a model. External source transmission requires explicit configuration and consent. Keep non-AI guidance available. Require independent verification of fixes and explicit authorization before any change to a connected repository.

## Push ingress

Authenticate original bytes with a dedicated high-entropy GitHub App secret and constant-time signature comparison. GitHub signs the body only. Treat delivery and event headers as untrusted routing metadata. A second unique digest blocks identical signed bytes under a changed delivery UUID. This can also suppress byte-identical legitimate pushes. There is no signed freshness timestamp. Preserve receipts, use TLS, limit request rate at ingress and reconcile missed heads manually. Never grant access based on payload fields alone. Recheck the current connection and provider permissions. See [push controls](GITHUB_INTEGRATION.md#push-webhooks).

## Assessment evidence

The [reviewer's public key](FULL_ASSESSMENT.md#configuration) is a deployment-wide trust anchor. Reviewers can attest to coverage across projects, so restrict signing authority, independently verify file execution and approved policy, and audit key and policy changes. Separate deployments are required for independent signing domains. Protect the private inbox and never accept signed reports from repository paths. Validate exact packet binding and recheck authorization and branch version at publication. Treat every report as untrusted even after authentication. Keep pre-redacted inputs private. No external assessment engine runs on the application host.

The [receipt](FULL_ASSESSMENT.md#evidence-receipts) assumes a trusted database and a protected reviewer archive. Recheck current local authorization and explicit fresh coverage before accepting any fix. Protect the original signed packet separately for independent verification. The owner summary reveals only state, scan ID and digests.

## Static import analysis

The [graph operation](IMPORT_GRAPHS.md) is restricted to trusted operators. The parser receives a bounded manifest and text on stdin, runs with an empty environment, isolated Python imports, neutral working directory, resource limits and suppressed stderr. It never imports repository packages, loads project configuration or opens a path supplied by an import. Output is restricted to file indices, lines and known codes. Private paths remain sensitive in the database and query output.

Native parsers can fail on hostile input. Process limits do not isolate a compromised native extension from the worker account or network. Restrict use to controlled fixtures until a separate low-privilege execution boundary denies network, credentials, host process access and unrelated filesystem access and enforces quotas. Keep provider and database access in the supervisor. No deployment isolation is provisioned by this phase.

## Continuous evidence reuse

Treat the [signed carry statement](CONTINUOUS_REVIEW.md#signed-packet) as an independent reviewer assertion. Check the exact branch baseline, previous packet, signer and detector identities, immutable current and historical hashes, graph-based scope and full-review age before accepting it. Only unchanged file-local evidence qualifies. Keep carried paths and impact reasons private. Preserve separate fresh and carried counts. No repository-supplied file, advisory inventory or unsigned reviewer assertion may create trust. A compromised signer can make false assertions about external work. Rotate keys and require fresh full review after a trust change.

## Red Team coordination

[Red Team reviews](RED_TEAM.md) are opt-in and restricted to allowlisted static actions (`EVIDENCE_REVIEW`, `ENTRY_POINT_TRACE`). Scope validation rejects traversal, `.git` and non-manifest paths and enforces `dynamic_allowed`, `network_allowed`, `external_egress` and `agent_execution` as `false`. Tasks on `securelen.red` carry only an opaque review UUID and recheck approval, expiry, active ownership, repository connection status, branch version and policy digest before reading persisted evidence. `VERIFIED` decisions require signed completed tool evidence and an echoed frozen `evidence_digest`. Automated tracing never fabricates confidence scores or claims runtime exploitability from static imports. In the current single-owner model, separation of duties between requester and approver requires future team RBAC before multi-user production use.

