# Development roadmap

Follow [project state](PROJECT_STATE.md) for the next incomplete prompt. Deliver one numbered prompt per instruction. The five phases group related work. Apply the [MVP priorities](PROJECT_SCOPE.md#delivery-priorities) across them. Document deferred enhancements separately from mandatory acceptance evidence.

## Phase 1 — Foundation

01 monorepo and setup, 02 persistence and migrations, 03 authentication and project API, 04 GitHub App authorization and 05 exact Git synchronization are implemented with [verification limits](IMPLEMENTATION_AUDIT.md). 06A completed the open-source-first correction, audit, register, adapter design and specialist skills. No engine was installed. Apply the [adoption gate](OPEN_SOURCE_STRATEGY.md) to new components.

### Prompt 06

Implemented and verified locally with signed fixtures, PostgreSQL, Redis, Celery, local Git and mocked GitHub. [Live delivery verification](GITHUB_INTEGRATION.md#push-webhooks) remains outstanding.

- Accept bounded deliveries with configured signature verification over original bytes before parsing. Reject missing or invalid signatures. Persist minimal validated metadata and enforce provider delivery uniqueness under concurrency. Never store raw payloads or credentials.
- Resolve installation, immutable repository identity and monitored branch against active grants. The same external repository may have several local connections. Use a global WebhookEvent with idempotent per-connection dispatch without leaking data or losing authorized recipients.
- Commit before publication. Recover failed publication and retry safely. Reauthorize on workers. Synchronize the exact push target. Handle branch deletion without fetching a zero SHA and prevent stale state after rapid or non-linear pushes. No assessment or baseline advancement.
- Accept when signed fixture deliveries reach the existing synchronization workflow, invalid and unauthorized events cause no jobs, and duplicate, replay, multi-project, revoked access, deletion, ordering and recovery tests pass. Document setup and distinguish local verification from live delivery.

## Remaining prompts

Phase 2 covers open-source security tools (07–08), phase 3 core intelligence (09–11), phase 4 evidence review and remediation (12–15), and phase 5 platform delivery (16–18). Prompt 07 completed the [controlled fixture checks](SCANNER_ARCHITECTURE.md). Prompt 08 is partial. [Signed report review](FULL_ASSESSMENT.md), history and conditional publication are implemented. Automatic scanner execution on connected repositories remains outstanding. The tests use synthetic evidence and mocked GitHub.

Prompt 09 implements [on-demand import graphs](IMPORT_GRAPHS.md) with local backfill and query tests. It uses the available snapshot and signed baseline contracts from 05 and 08 independently of scanner execution.

Prompt 10 implements [change detection and impact review](CHANGE_IMPACT.md). Controlled histories verify exact commit comparisons, review selections from both graph versions and conservative widening. Prompt 11 is partial. Verified pushes can queue [signed incremental review](CONTINUOUS_REVIEW.md), including conservative full fallback and periodic refresh. Local synthetic tests verify carry checks and branch publication. The Prompt 08 execution gap remains. No live automatic scanner run has been verified. Prompt 12 implements [approval-gated Red Team coordination](RED_TEAM.md) over persisted findings and import graphs on the `securelen.red` queue with no unrestricted agent or dynamic actions. Prompt 13 implements [Blue Team vulnerability management](BLUE_TEAM.md) with coverage-aware resolution, reopen reconciliation, deterministic priorities, offline OSV advisory linking, occurrence-linked remediations and an evaluated one-way DefectDojo export payload. Prompt 14 implements [offline remediation guidance, opt-in grounded AI suggestions and scoped fix verification](REMEDIATION.md) behind the existing `IntelligenceProvider` port with no external SDK or automatic patching. Prompt 15 has not started.

| Prompt | Prerequisites | Prefer to reuse | Acceptance evidence |
|---|---|---|---|
| 07 Open-source scanner integration and unified adapters | 06, 06A and approved artifacts, rules and isolation for real runs | CE, Gitleaks, OSV-Scanner, JSON and SARIF | Exercise approved tools on controlled local fixtures. Verify traceable, normalized and redacted results, coverage, deadlines and explicit unavailable or error states for each tool |
| 08 Full repository security assessment and trusted baseline | 07 and exact snapshots | Celery, PostgreSQL, existing scans and occurrences | Initial sync schedules a full assessment with progress, persistent results and atomic scanner-only baseline publication. Graphs wait for 09. Failed, partial and stale attempts cannot advance baseline |
| 09 Code intelligence and dependency graph integration | 05, 08 and grammar review | Python ast, Tree-sitter bindings, dependency-cruiser, NetworkX | Versioned import graphs for both snapshots, reverse queries, unresolved imports, tested cycles, unsupported constructs and baseline backfill |
| 10 Change detection and dependency-aware impact | 09 and retained revisions | Git and NetworkX | Added, edited, renamed and deleted fixtures use both graphs. Explain per-scanner selections, forward context and full fallback on uncertainty |
| 11 Incremental orchestration and continuous GitHub-triggered assessments | Verified 06 and 08–10 | Celery, Redis, adapters, GitHub App | Real assessments from idempotent verified pushes against trusted branch state, per-tool plans, full fallback, periodic refresh, preserved findings and stale-job rejection |
| 12 Evidence-based Red Team coordination | 11, approved scope and review policy | Existing tool outputs, audit and evidence stores | Trace suspected versus verified findings to evidence, confidence and supported entry points. Test approvals and denials. No unrestricted agent actions |
| 13 Blue Team vulnerability management and intelligence | 12 and coverage-aware history | Local lifecycle, OSV intelligence | Link priorities and remediation to occurrences across commits. Evaluate optional DefectDojo export. Deduplication, reopen and partial-report tests preserve unaffected records |
| 14 AI-assisted remediation and fix verification | 13 and approved data policy | Existing provider port, approved SDK and adapters | Basic guidance and scoped retests work offline without AI. Optional structured suggestions require grounded evidence and consent for external code. No automatic patching |
| 15 Controlled dynamic assessment | 12–14 and authorized disposable lab | ZAP, optional Juice Shop | Import authorized lab results or demonstrate isolated execution with target containment, expiry, budgets and sanitized evidence. Defer execution without isolation |
| 16 Complete frontend, dashboard, dependency visualization and reporting | 11–14, stable API and documented 15 disposition | React, TypeScript, existing API contracts | Complete the core user journey below with live backend data and tenant-isolated reports |
| 17 End-to-end tests, performance evaluation and hardening | 16 and reproducible benchmark corpus | Pytest, Vitest, Git fixtures and pinned tools | Reproduce the [comparison protocol](PROJECT_SCOPE.md#comparison-protocol). Exercise authorization, webhook, scanner, graph, recovery and resource limits end to end. Review platform security and correct critical defects |
| 18 Deployment configuration, academic documentation and demonstration | 17, license review and approved operations plan | Compose, Alembic, existing runbooks and SBOM | Reproduce deployment, environment, GitHub App and webhook setup, backup, restoration and rollback. Deliver diagrams, API and user guides, research methods, results, limitations and demo. Verify before claiming production readiness |

### Prompt 16 user journey

Sign in, create a project, connect GitHub, select a repository and follow assessment progress. Inspect findings, Red and Blue reviews, commit timeline, dependencies, full versus incremental comparisons, remediation and fix verification. Generate a report and manage settings. Provide accessible loading, empty, unavailable, error, partial and stale states. Never substitute demonstration statistics for missing backend data.
