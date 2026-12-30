# Development roadmap

## Historical instructions and delivery

01 foundation, 02 database, 03 backend API, 04 GitHub App and 05 repository synchronization are implemented with [verification limits](IMPLEMENTATION_AUDIT.md). 06 GitHub webhook integration is **incomplete**. WebhookEvent deduplication alone does not deliver events. Before 11 require a separately approved 06 completion with signature verification over original bytes, tenant and installation checks, replay rejection, exact-target dispatch and failure recovery tests.

**06A — Open-source-first architecture correction.** Research, audit, register, adapter design, local skills and this roadmap only. Subsequent rows require explicit instructions. Every new dependency must pass the [adoption gate](OPEN_SOURCE_STRATEGY.md).

| Prompt | Prerequisites | Prefer to reuse | Acceptance evidence |
|---|---|---|---|
| 07 Open-source scanner integration and unified adapters | 05, 06A and approved artifacts, rules and isolation for real runs | CE, Gitleaks, OSV-Scanner, JSON and SARIF | Common probes, bounded collection, redacted normalization and honest coverage pass fixtures including failures |
| 08 Full repository security assessment and trusted baseline | 07 and exact snapshots | Celery, PostgreSQL, existing scans and occurrences | Complete supported run publishes atomically. Failed, partial and stale attempts cannot advance baseline |
| 09 Code intelligence and dependency graph integration | 05, 08 and grammar review | Python ast, Tree-sitter bindings, dependency-cruiser, NetworkX | Versioned import graphs for both snapshots, tested cycles, unsupported constructs and baseline backfill |
| 10 Change detection and dependency-aware impact | 09 and retained revisions | Git and NetworkX | Added, edited, renamed and deleted fixtures use both graphs. Uncertain history widens scope |
| 11 Incremental orchestration and continuous GitHub-triggered assessments | Verified 06 and 08–10 | Celery, Redis, adapters, GitHub App | Idempotent verified pushes, per-tool plans, full fallback, periodic refresh, preserved findings and stale-job rejection |
| 12 Evidence-based Red Team coordination | 11, approved scope and review policy | Existing tool outputs, audit and evidence stores | Evidence-linked reviews with approval and denial tests. No unrestricted agent actions |
| 13 Blue Team vulnerability management and intelligence | 12 and coverage-aware history | Local lifecycle, OSV intelligence | Priorities, deduplication, reopen and partial-report tests preserve unaffected records |
| 14 AI-assisted remediation and fix verification | 13 and approved data policy | Existing provider port, approved SDK and adapters | Redacted advisory suggestions require review and independent retest. No automatic patching |
| 15 Controlled dynamic assessment | 12–14 and authorized disposable lab | ZAP, optional Juice Shop | Demonstrate target containment, approval expiry, cleanup and sanitized evidence without external traffic |
| 16 Complete frontend, dashboard, dependency visualization and reporting | 11–15 and stable API | React, TypeScript, existing API contracts | Accessible tenant-isolated views distinguish stale, partial and verified evidence and protect exports |
| 17 End-to-end tests, performance evaluation and hardening | 16 and reproducible benchmark corpus | Pytest, Vitest, Git fixtures and pinned tools | Report paired runtime, files, resources, missed findings, detection coverage, false positives and fix accuracy. Resolve critical isolation regressions |
| 18 Deployment configuration, academic documentation and demonstration | 17, license review and approved operations plan | Compose, Alembic, existing runbooks and SBOM | Reproduce setup, restoration and rollback. Deliver attributed components, limitations, measured results and authorized demonstration |
