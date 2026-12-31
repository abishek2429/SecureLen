# Evidence-based Red Team coordination

Prompt 12 adds an opt-in, approval-gated static review workflow on top of persisted assessment observations and versioned import graphs. It never executes submitted code, launches dynamic probes, opens outbound network connections, calls external models or runs unrestricted agents. Controlled dynamic assessment remains deferred to Prompt 15.

## Configuration

1. Run `uv run alembic upgrade head` from `backend` to apply migration `c8f412e9a301`.
2. Set `RED_TEAM_ENABLED=true` and `RED_TEAM_POLICY_DIGEST` to the 64-character lowercase SHA-256 digest of the approved review policy on both API and worker processes. Optional bounds: `RED_TEAM_MAX_TTL_MINUTES` (1–1440, default 60) and `RED_TEAM_MAX_HOPS` (1–16, default 6).
3. Run a Celery worker consuming the existing `securelen.red` queue alongside the normal broker configuration. Tasks carry only the opaque `red_team_reviews.id` UUID under task name `securelen.red.review`.

When disabled or unconfigured, review requests and approvals fail closed with HTTP `503`.

## Actions and scope guardrails

Only two read-only static actions are allowlisted:

- `EVIDENCE_REVIEW`: verifies persisted scan completion, complete coverage, pinned tool artifact digest, snapshot digest and signed `packet_digest` for the target occurrence, then computes a deterministic `evidence_digest`.
- `ENTRY_POINT_TRACE`: performs the same evidence verification and runs a bounded, cycle-safe reverse-import BFS over the commit's persisted `ImportGraph` (using NetworkX) to collect candidate entry points.

Every scope must declare explicit repository-relative paths (1–100 entries, no absolute paths, traversal segments, backslashes, control characters or `.git`), include the target occurrence's file path, match existing `SourceFile` rows for that exact commit and keep `dynamic_allowed`, `network_allowed`, `external_egress` and `agent_execution` strictly `false`. Unknown request fields and unsupported actions are rejected with HTTP `422`.

## Workflow and state transitions

1. **Request (`POST /api/v1/red-team/reviews`)**: creates a `PENDING_APPROVAL` record with mandatory expiry (`expires_at`), policy digest, branch version and justification. Never queues or modifies finding state. A partial unique index prevents duplicate active reviews (`PENDING_APPROVAL`, `APPROVED`, `RUNNING`) for the same occurrence and action.
2. **Approve (`POST /api/v1/red-team/reviews/{id}/approve`)**: rechecks active owner, project, repository `CONNECTED` status, branch version, expiry, policy digest and restricted scope before setting `APPROVED` and committing. Only after commit does it publish `securelen.red.review` with the opaque review UUID to `securelen.red`. Broker failure transitions the review to `FAILED` with `publication_failed`.
3. **Deny (`POST /api/v1/red-team/reviews/{id}/deny`)**: records `DENIED` with required rationale and audit log. Publishes no task and blocks subsequent approval or worker execution.
4. **Cancel (`POST /api/v1/red-team/reviews/{id}/cancel`)**: transitions `PENDING_APPROVAL` or `APPROVED` reviews to `CANCELLED`, preventing worker execution.
5. **Worker trace (`securelen.red.review`)**: rechecks `APPROVED` state, expiry, active owner/project/repository, branch version, policy digest, action allowlist and manifest scope containment. Marks `EXPIRED` or `CANCELLED` on staleness/expiry without mutating findings. On completion:
   - `SUSPECTED` with `IMPORT_GRAPH_CANDIDATE` when signed completed tool evidence is verified and at least one candidate entry point is found.
   - `SUSPECTED` with `SIGNED_EVIDENCE` when signed completed tool evidence is verified without candidate entry points.
   - `INCONCLUSIVE` with `STATIC_OBSERVATION` when scan/packet/tool evidence is unsigned, partial or limited.
   - `confidence` stays `null` during automated tracing; no numeric score is invented.
   - Candidate entry points are labeled `basis: "IMPORT_GRAPH"` and `reachability: "CANDIDATE_ONLY"`. Gaps (`import_graph_unavailable`, `target_not_in_graph`, `max_hops_reached`, `cycle_only_no_root`, `entry_points_truncated`, `graph_has_gaps`) are recorded explicitly.
6. **Decision (`POST /api/v1/red-team/reviews/{id}/decision`)**: requires `COMPLETED` status and an exact echoed `evidence_digest` (HTTP `409` on mismatch). `VERIFIED` requires `proof_strength` in `SIGNED_EVIDENCE` or `IMPORT_GRAPH_CANDIDATE` and cannot overwrite `RESOLVED` or `FALSE_POSITIVE` findings. `VERIFIED` confirms the reviewed occurrence and finding; `REJECTED` marks only the reviewed occurrence `REJECTED` while preserving the parent finding for Blue Team review (Prompt 13); `SUSPECTED` moves `OPEN`/`REOPENED` findings to `UNDER_REVIEW`; `INCONCLUSIVE` leaves finding status unchanged. `confidence` is stored only when explicitly supplied by the reviewer.

Every lifecycle step writes an immutable `AuditLog` entry with `resource_type="red_team_review"` and sanitized metadata.

## Limitations

- Single-owner authorization model: SecureLen does not yet have multi-user team roles, so separation of duties between requester and approver/reviewer is enforced by distinct explicit workflow steps rather than distinct principals.
- Static import graphs indicate possible file dependencies only; they cannot prove data flow, runtime call paths or exploitability.
- Live automatic scanner execution (Prompts 08/11) and controlled dynamic lab execution (Prompt 15) remain separate open items.
- The workflow tests use mocked Celery broker publishing on broker-contract checks plus local PostgreSQL integration; a dedicated end-to-end live Red Team worker deployment test remains part of Prompt 17.
