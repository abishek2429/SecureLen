# Database design

PostgreSQL 17 holds revision metadata and history. SQLAlchemy maps UUID identities and timezone-aware timestamps. The application connects in UTC. Alembic owns DDL.

```mermaid
erDiagram
 User ||--o{ Project : owns
 Project ||--o{ Repository : groups
 Repository ||--o{ RepositoryBranch : tracks
 Repository ||--o{ Commit : contains
 Commit ||--o{ CommitParent : child
 Commit ||--o{ CommitParent : parent
 RepositoryBranch ||--o{ Scan : runs
 RepositoryBranch |o--o| Scan : baseline
 Commit ||--o{ Scan : target
 Commit ||--o{ SourceFile : snapshots
 SourceFile ||--o{ CodeSymbol : defines
 SourceFile ||--o{ CodeRelationship : endpoint
 CodeSymbol |o--o{ CodeRelationship : refines
 Commit ||--o{ CodeChange : compared
 Scan ||--o{ ScanTarget : selects
 SourceFile ||--o{ ScanTarget : scopes
 RepositoryBranch ||--o{ Vulnerability : tracks
 Vulnerability ||--o{ VulnerabilityOccurrence : retains
 Scan ||--o{ VulnerabilityOccurrence : observes
 Vulnerability ||--o{ Remediation : recommends
 Repository o|--o{ WebhookEvent : legacy
 WebhookEvent ||--o{ WebhookDispatch : routes
 RepositoryBranch ||--o{ WebhookDispatch : receives
 SynchronizationJob o|--o{ WebhookDispatch : tracks
 User |o--o{ AuditLog : acts
```

## Ownership and history

Users own named projects. Each repository belongs to one project and has a unique provider and external ID pair within that project. Branch names are unique per repository. A branch tracks its latest observed commit independently of its trusted baseline scan. Commits are shared across branches, keyed by repository and SHA. Ordered commit parents form the only extra table, preserving first-parent order and arbitrary merges. Importers must reject longer ancestry cycles.

## Snapshot and scope

Source files store paths, language and hashes per commit. Code symbols attach qualified spans to those files. Each directed code relationship has two file endpoints, optionally refined by symbols from the corresponding files. Composite keys enforce a single snapshot. Code changes retain both revision IDs and old/new paths even for deleted files. Rename records link historical paths without assuming that identical hashes imply identity. Optional JSONB ranges describe old and new diff hunks.

Scan targets record a file and optionally a symbol in the target revision with one row per selection reason. Deletions remain in the diff and affected surviving targets belong to the new snapshot. Scans retain mode, trigger, timing, failure and coverage. Duration derives from timestamps. JSONB coverage holds tool versions, exclusions and per-tool counts. Complete signed reviews also store a private [receipt](FULL_ASSESSMENT.md#evidence-receipts) in `coverage_details`. Older rows remain unchanged. No receipt is inferred from legacy counts.

## Baselines and incremental persistence

1. Persist repository, branch and immutable commits. Queue a FULL scan against a pinned commit. Store its complete file and relationship snapshot, targets and observations. A full fallback uses FULL with a FULL_FALLBACK reason and records the reason in coverage details.
2. The generated scans.eligible_id equals the scan UUID only for COMPLETED with COMPLETE coverage. The branch foreign key pairs this value with the branch ID. Publish the pointer in the same transaction as successful reconciliation. Complete means all required work for the declared scope succeeded. Partial results remain queryable. The baseline commit comes from the referenced scan.
3. Webhook events deduplicate by provider and delivery ID. Per-connection dispatches use transactional claims and bounded retries. Advance the observed head separately. Compare against the trusted commit, retaining both snapshots, diff hunks and all selection reasons. INCREMENTAL requires a base commit. Carry forward unchanged metadata when materializing the next snapshot.
4. Capture branch version, head and prior baseline at scheduling. At publication verify all three against the original values. Use a conditional update matching that version and increment it, or flush the originally loaded versioned ORM object. On zero rows or StaleDataError roll back and reassess. Reloading a fresh object without comparing the scheduled version loses this protection. Bulk SQL bypasses ORM version checks. The schema cannot determine ancestry, actual completeness or freshness by itself.

## Findings and retention

Each vulnerability has a unique fingerprint per branch, severity, confidence from zero to one and first/last observed scans. Future fingerprints should include stable rule identity, normalized context and symbol identity across moves, avoiding dependence on line numbers alone. Versioning and collision handling remain open. Occurrences retain the scanner, validation, optional symbol, line span and sanitized evidence at a scan's target commit. Read the historical path through the linked source file. Fileless observations are currently unsupported.

OPEN, UNDER_REVIEW, CONFIRMED, RESOLVED, REOPENED and FALSE_POSITIVE represent current state. Remediations retain source, proposed change and verification separately. Only verified coverage can justify resolution. Never change unscanned findings based on absence. First/last chronology and transitions require future service checks. Audit logs identify actor (null for system), action and resource without a polymorphic foreign key.

No delete cascades. PostgreSQL NO ACTION blocks deleting referenced parents. Use disabled or disconnected states and retain historical records. Leaf rows remain mutable by privileged writers. Deny DELETE and schema ownership to runtime roles, restrict updates to historical tables and plan a reviewed retention policy before production. No automatic purge exists.

## Indexes and security

Composite uniqueness supports scoped foreign keys. Branch/time and status/time indexes support history and queues. Forward and reverse edge indexes start with commit and endpoint file, followed by symbol. Occurrences support lookup by scan or finding. Target uniqueness treats null symbols as equal (PostgreSQL 15+). PostgreSQL text indexes impose key size limits on very long paths. Benchmark before adding partitions or more indexes.

Use credential-free repository URLs. Never persist access tokens, raw webhook bodies or complete source. Validate and redact metadata, commit subjects, failures, recommendations, evidence and audit fields before insertion. JSONB does not sanitize input. Keep credentials outside version control. Use separate migration and restricted application roles for shared deployments. The Compose bootstrap role is for local setup only. Phase 3 adds owner-scoped application queries. Database-level tenant isolation remains future work.

## Migrations

Follow the root README for local credentials and dependency setup. From the repository root with the default Compose settings run

```sh
docker compose up -d --wait postgres
cd backend
uv run alembic upgrade head
uv run alembic current
uv run alembic check
SECURELEN_TEST_POSTGRES=1 uv run pytest -q
```

The tests create a separate temporary PostgreSQL 17 container on a random loopback port. They exercise downgrade to base and re-upgrade. Never downgrade a populated installation to base, which drops all application tables. Back up before schema changes. Generate future revisions against a disposable upgraded database using `uv run alembic revision --autogenerate -m "describe change"`. Review constraints, enum checks and ordering manually. The branch baseline foreign key must be added after scans and dropped before scans.

## Phase 3 migration

Revision 96db12ab3100 adds a unique lower(email) index, nullable Argon2id password hashes for compatibility with existing users, project description and archival time, and auth_sessions linked to users. Review legacy case-insensitive collisions before upgrade. Conflicts abort migration without merging identities. Legacy accounts without a hash cannot log in. Session rows contain unique credential digests, access and absolute expiry and optional revocation time. A downgrade removes credentials, sessions and archive markers and can make archived records visible again. Use disposable databases for rollback testing. See [API design](API_DESIGN.md).

## Phase 4 migration

Revision b341afe61d25 adds github_identities with unique user and GitHub IDs and encrypted grant bytes. Repositories reference that identity and store installation ID, owner ID, whitelisted metadata, lifecycle timestamps and assessment readiness. Installation membership is checked live rather than copied to a grant table. Unique (project_id, provider, github_repository_id) allows independently authorized projects to retain separate histories for the same upstream repository. Review duplicate external IDs and incompatible connection states before any downgrade. PostgreSQL rejects a lossy rollback.

Branch observed_sha is the provider observation. latest_commit_id remains reserved for a locally synchronized revision. The last successful assessment and trusted baseline are derived from completed scan history and baseline_scan_id respectively. Monitoring and missing flags are branch-specific. No commit row, scan or baseline is synthesized at connection. See [integration lifecycle](GITHUB_INTEGRATION.md).

## Phase 5 migration

Revision 16342bd99483 adds bounded commit message and committer fields, synchronization_jobs with a composite repository/branch key and a partial unique active-branch index, and repository_snapshots with a repository/commit key and unique repository/SHA. Jobs capture actor, branch version, operation, trigger, correlation ID, timing, attempts, target, resolution and sanitized outcomes. Snapshot rows retain digest, inventory and lifecycle independently of source eviction. Use Alembic upgrade head. Back up job and inventory data before any rollback. Downgrading discards these records and does not remove files.

## Push delivery persistence

Revision 45a122b1bf20 retains legacy WebhookEvent repository links as nullable. New global receipts are unique by provider and delivery ID and separately by SHA-256 body digest. PROCESSED on a receipt means routing committed, even for zero recipients. WebhookDispatch is unique per event and local repository. It binds the branch, installation, connection time and exact target (null for deletion). Indexed due_at drives polling. A job link and attempt count track processing until terminal PROCESSED or FAILED with null due_at. Prior jobs remain in sync history. Retain receipts for replay protection. Downgrade refuses to discard recorded push deliveries. Back up and reconcile them before any schema rollback.

## Full assessment reviews

Revision f6c82112c982 adds indexed scans.review_due_at. Due rows represent pending work or running claims awaiting recovery. Terminal rows clear the field. Existing history is untouched. Unknown severity and confidence are nullable to avoid inventing ratings. PostgreSQL rejects a downgrade to NOT NULL if unknown ratings exist. Back up and review data before rollback.

Scanner coverage details include branch version, policy and snapshot digests, tool counts, limitations and a digest of the signed packet after successful decoding. Per-commit SourceFile rows retain content hashes. INITIAL_FULL targets describe the requested snapshot, including for manual full reviews. They do not assert per-file execution. A SHA-256 of scanner, approved detector and path separated by NUL groups observations per branch. Multiple locations remain distinct occurrences. Renames can create new groups. Reobserved resolved findings reopen. Missing observations never close groups. See [publication rules](FULL_ASSESSMENT.md#workflow).

## Import graphs

Revision b73e0126ca42 adds import_graphs with one immutable record per commit and extractor version, including snapshot digest, parser input count and JSONB location diagnostics. Existing source_files supply nodes. Optional graph_id and source_line on code_relationships preserve older records. A composite foreign key ties graph and endpoints to the same commit. Graph edges require IMPORTS and a positive line number. Existing forward and reverse commit indexes remain applicable. [Backfill](IMPORT_GRAPHS.md) is independent of scan history. The scan's original graph flag still describes the evidence at review time. Downgrade discards new graph records and their edges only. Back up first and test only on disposable databases.

## File change history

Prompt 10 reuses code_changes and the revision pair index. The [comparison service](CHANGE_IMPACT.md) serializes writes under the repository row lock, reuses identical metadata for an immutable commit pair across branches and rejects conflicting rows. Branch-specific findings and review selections stay separate. Empty comparisons create no rows. File-only comparisons leave line_ranges null. No new migration or scan target writes are required.

## Continuous evidence lineage

[Push reviews](CONTINUOUS_REVIEW.md) reuse scans.review_due_at, the eligible branch baseline key, scan_targets, occurrences and immutable source_files. PUSH starts as FULL pending verification. The switch to INCREMENTAL and assignment of base_commit_id share a database flush. Private coverage_details retains the prior scan ID and packet digest, full review ID and expiry, signer and detector digests, graph version, impact reasons, carried paths and per-tool counts. A carried path receives no new occurrence merely for reuse. Scan targets describe the combined snapshot inventory. Unchanged inputs needed for whole-snapshot evidence can have FULL_FALLBACK reason even within an incremental attempt. Publication still requires complete verified policy coverage and the expected branch state. No schema change.

## Red Team reviews

Revision c8f412e9a301 adds `red_team_reviews` with composite foreign keys binding repository, branch, scan, commit and vulnerability, plus foreign keys to the target occurrence and requesting/deciding users. Strict checks restrict `action`, `status`, `verdict`, `confidence` (0–1 nullable), `proof_strength`, `policy_digest` and `evidence_digest`. A partial unique index (`uq_red_active_occurrence_action`) prevents duplicate active reviews (`PENDING_APPROVAL`, `APPROVED`, `RUNNING`) per occurrence and action. Optimistic `version` guards concurrent updates. Downgrade refuses to drop recorded review history. See [Red Team workflow](RED_TEAM.md).

## Blue Team remediations

Revision d9a73b1c4e20 extends `remediations` with nullable `occurrence_id` (indexed FK to `vulnerability_occurrences`), `scan_id` (FK to `scans`), `commit_id` (FK to `commits`), `owner_id` (FK to `users`), `priority` (checked `P1`–`P4`), `advisory_id` and `updated_at`. Existing remediation records remain valid. API validation enforces allowlisted `source` values and advisory/CWE formats without breaking legacy fixture rows. Downgrade refuses to discard populated occurrence, priority or advisory metadata. See [Blue Team workflow](BLUE_TEAM.md).

## Dynamic assessments

Revision e1b52c7f9d40 adds `dynamic_assessments` with a composite foreign key binding repository and branch, check constraints locking `execution_mode = 'LAB_REPORT_IMPORT'`, `status IN ('IMPORTED','REJECTED')`, 64-hex digests, `alert_count >= 0` and `expires_at > authorized_at`. Raw HTTP evidence and query values are excluded before insertion. Dynamic records never alter `repository_branches.baseline_scan_id` or `source_files`. Downgrade refuses to drop recorded imports. See [dynamic assessment](DYNAMIC_ASSESSMENT.md).



