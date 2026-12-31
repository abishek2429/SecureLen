# Architecture

React renders a landing page. FastAPI manages accounts, projects and GitHub connections. PostgreSQL holds durable state. Redis and Celery support diagnostics and authorized Git synchronization. [GitHub push dispatch](GITHUB_INTEGRATION.md#push-webhooks) uses a PostgreSQL outbox and Celery Beat. Optional [full assessment review](FULL_ASSESSMENT.md) checks externally signed evidence against a synchronized snapshot. See the [audit](IMPLEMENTATION_AUDIT.md).

Use the [component decisions](OPEN_SOURCE_STRATEGY.md) and [adapter contracts](SCANNER_ARCHITECTURE.md). SecureLen selects scope, tracks evidence and coordinates publication. External tools supply analysis. Start with file import edges and reverse dependents across old and new snapshots. Import graphs alone cannot establish data flow.

## Planned boundaries

Keep one Python application and dependency graph so API and Celery workers can share versioned contracts. Long-running work belongs on workers with Redis as broker. Phase 2 provides the [schema](DATABASE_DESIGN.md) for PostgreSQL to hold authoritative state through SQLAlchemy and Alembic. Workers coordinate isolated execution outside the API trust boundary.

These are logical responsibilities within a modular monolith. Reuse existing backend/app modules. Add packages only with working implementations. Exchange immutable revision identifiers and typed records across modules. Only composition code selects concrete adapters.

| Package | Owner and contract |
| --- | --- |
| accounts, security and projects | Authenticate principals, scope active project access and preserve attribution. |
| github and sync | Verify grants, manage connections and translate authorized Git operations into immutable snapshots. |
| github/webhooks and github/dispatch | Authenticate delivery, deduplicate and route exact revisions to authorized synchronization jobs. |
| baseline | Baseline Analysis owns complete revision manifests, coverage and atomic publication. |
| graph/extract and graph/analysis | Extract file imports and diagnostics using Python ast and Tree-sitter within resource limits. |
| graph/service | Persist [versioned import graphs](IMPORT_GRAPHS.md) for synchronized and trusted revisions. Query reverse file dependencies with NetworkX. |
| impact/changes and sync/git | Compare exact trees and validate additions, edits, renames and removals. |
| impact/service and impact/scope | Record commit-pair changes and produce [private review inventories](CHANGE_IMPACT.md) with per-tool exclusions and reasons for widening scope. |
| assessments/service and assessments/continuous | Queue [signed reviews](CONTINUOUS_REVIEW.md), verify incremental evidence reuse and schedule periodic full renewal. |
| red_team | Approval-gated [evidence review and import-graph candidate tracing](RED_TEAM.md) with audit logs and no unrestricted agent or dynamic actions. |
| blue_team | Coverage-aware [vulnerability lifecycle, deterministic priorities, occurrence-linked remediations, offline OSV linking and one-way DefectDojo export](BLUE_TEAM.md). |
| intelligence and verification | Offline [remediation playbooks, opt-in grounded AI suggestions behind `IntelligenceProvider` and scoped fix retest verification](REMEDIATION.md). No automatic patching. |
| tests and benchmarks | Reproduce histories and evaluate actual coverage using the [comparison protocol](PROJECT_SCOPE.md#comparison-protocol). |
| reporting | Tenant-isolated JSON report summaries and bounded import-graph reads under `/api/v1/reports`. |
| api and frontend | Thin FastAPI routes and React 19 dashboard covering auth, projects, GitHub links, sync/scans, findings, Red/Blue reviews, dependency SVG/table, reports, remediation, fix retests and settings. |

Graph construction is currently a separate operator action. It reuses file identities from sync/manifest and cannot publish a trusted scan. Joint graph and assessment publication below is a future workflow.

The protocols in app/ports.py separate tools and AI providers. The [scanner boundary](SCANNER_ARCHITECTURE.md) normalizes Semgrep, Gitleaks and OSV-Scanner reports and tracks coverage independently of persistence. The [Phase 3 API and worker](API_DESIGN.md) support project management and diagnostics. Only the fixture lab executes tools. The baseline worker verifies existing reports, stores observations and conditionally publishes scanner coverage. ZAP remains future work.

## Branch state contract

Keep the latest observed GitHub head, synchronized revision, last attempted target, last successful analysis and trusted baseline distinct. Assessment history belongs to scans. Trust requires sufficient compatible coverage and a successful conditional publication. When A is trusted, B fails and C is incomplete, assess D against A. If the base cannot be recovered, record why a full run is required. If the target is unavailable, stop. Never substitute another revision.

## First connection (target workflow)

1. Verify access and pin the selected branch head to an immutable commit.
2. Inventory languages, frameworks and dependencies. Record exclusions. Prompt 08 tracks scanner coverage only. From 09, parse supported files and build the dependency graph, including backfill for earlier baselines.
3. Schedule all applicable assessment jobs under an explicit policy. Store evidence, coverage, tool and rule versions and elapsed time.
4. Publish the graph, revision and finding state together only after required work succeeds. Preserve incomplete attempts separately.

## Subsequent pushes

Opt-in [continuous review](CONTINUOUS_REVIEW.md) links push synchronization to signed evidence review. It recomputes the file-level comparison at receipt and can publish a compatible incremental baseline. Graph preparation remains a separate operator action. Automatic scanner execution, symbol-level analysis and automatic finding closure are outside this implementation.

1. Authenticate and deduplicate delivery. Recheck each monitored connection and synchronize the exact target. Compare the last successful baseline for that repository and branch with the pinned new head, accounting for missed pushes.
2. Diff both trees. Use old edges to locate consumers of removed symbols. Reparse changed units and update edges. Follow reverse dependencies transitively across both graph versions, including cycles only once.
3. Combine changed units and affected consumers. Fall back to complete assessment for missing or incompatible baselines, uncertain ancestry, unresolved dependencies, global policy or build changes, or broad impact. Record why. Tools requiring global context retain full scope.
4. Reconcile evidence only within successfully covered scope. Preserve prior observations elsewhere with their original revision. Require verification before closing findings. Publish by conditional update against the expected baseline so stale jobs cannot overwrite newer state.

## Open decisions

Branch policy, graph storage scaling, dynamic import handling, impact thresholds, finding identity across moves, evidence retention and isolation technology require evaluation. Compare targeted and complete runs on identical authorized revisions with matching tool versions before trusting scope reductions. Measure coverage disagreements alongside runtime.
Phase 4 separates [GitHub integration](GITHUB_INTEGRATION.md) into HTTP routes, provider transport, configuration, credential management and owner-scoped connection services. Only provider metadata crosses this boundary.
Phase 5 adds an asynchronous repository queue and [private bare caches and snapshots](REPOSITORY_SYNC.md). The API never invokes Git. Only observed and synchronized branch state can advance during intake.
