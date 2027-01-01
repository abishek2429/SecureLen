# SecureLen — Academic technical report

**Title**: *SecureLen — A Change-Aware Continuous Cybersecurity Assessment Framework Using Dependency-Aware Incremental Red and Blue Team Analysis*

## Abstract

Continuous security assessment of evolving web repositories faces a tension between analysis cost and coverage reliability. Re-running every analyzer across an entire codebase on every push is expensive, whereas naively scanning only modified files can miss regressions introduced through module dependencies or silently close unassessed findings. SecureLen implements an auditable, branch-versioned modular platform that separates repository observation, synchronization, attempted assessment and trusted baseline publication, combines static import-graph impact analysis with conservative full-review fallbacks, and links findings across commits through approval-gated Red Team reviews, coverage-aware Blue Team lifecycle management, offline remediation playbooks and scoped fix verification.

## Architecture and branch-state contract

```mermaid
flowchart LR
  UI["React 19 Dashboard"] --> API["FastAPI API v1"]
  GH["GitHub App / Signed Webhooks"] --> API
  API --> DB[("PostgreSQL 17")]
  API --> MQ[("Redis / Celery")]
  MQ --> SYNC["securelen.repositories (Git snapshots)"]
  MQ --> BASE["securelen.baseline (signed review)"]
  MQ --> RED["securelen.red (evidence trace)"]
  MQ --> BLUE["securelen.blue (reconciliation)"]
  SYNC --> DB
  BASE --> DB
  RED --> DB
  BLUE --> DB
```

```mermaid
stateDiagram-v2
  [*] --> Observed: GitHub head / push
  Observed --> Synchronized: Restricted Git snapshot
  Synchronized --> Attempted: Queued FULL / PUSH / PERIODIC scan
  Attempted --> TrustedBaseline: Complete verified coverage + branch version match
  Attempted --> PreservedPrior: Partial, failed, limited or stale (prior baseline kept)
```

## Research methodology

Following [PROJECT_SCOPE.md](PROJECT_SCOPE.md#comparison-protocol), deterministic Python and JS/TS histories are evaluated across three review strategies on identical revisions:

1. **Full**: complete supported source inventory (reference baseline, distinct from ground truth).
2. **Changed-files-only**: only directly modified files in the Git tree diff.
3. **Dependency-aware**: directly modified files plus transitive reverse-import dependents and context across both baseline and target versioned import graphs, with conservative fallback to `FULL` on uncertain ancestry, graph gaps, shared configuration/auth edits or widespread impact.

## Experimental results (Prompt 17 scope benchmark)

Executed 2026-12-31 via `uv run python ../scripts/benchmark_comparison.py` (`mode: scope_selection_only_no_live_scanners`; 21-file synthetic corpus, 20 Python + TS/TSX source files, 3 direct edits including `shared/auth.py` and `web/util.ts`, 7 ground-truth affected source units):

| Strategy | Selected / total | Missed vs ground truth | Outcome |
|---|---:|---:|---|
| Full | 20 / 20 | 0 | Complete reference inventory |
| Changed-files-only | 3 / 20 | 4 | Missed `routes/admin.py`, `routes/profile.py`, `web/client.ts`, `web/view.tsx` |
| Dependency-aware | 20 / 20 | 0 | Identified all 7 impact paths; conservatively fell back to `FULL` (`shared_configuration_or_access_control`) |

Single-process warm timings: `295.132 ms` (import-graph extraction for both revisions), `3.707 ms` (impact scope selection), `4,236,847` peak Python bytes (~4.04 MiB).

## Paired review results (Prompt 23)

The [performance evaluation](PERFORMANCE_EVALUATION.md) expands the experiment to 11 independent scenarios at two sizes. In the six cases with a complete targeted report, the dependency-aware plan selected 25 of 126 source file instances and included all 14 expected affected instances. Changed-only selection missed seven. Four other cases required full review and one supplied incomplete evidence. Graph preparation dominated local costs. The evidence does not establish end-to-end speedup or detection accuracy.

## Delivery ledger (Prompts 01–18)

| Prompts | Scope | Status |
|---|---|---|
| 01–06A | Foundation, PostgreSQL schema, auth/projects, GitHub App, Git sync, signed push webhooks, OSS strategy & audit | Implemented and verified locally (GitHub live delivery unverified) |
| 07–08 | Scanner adapter contracts + CLI lab; signed full assessment evidence review & guarded baseline publication | Partial (no automatic scanner execution on connected repos; signed inbox model) |
| 09–11 | Versioned import graphs, change impact review, continuous push-triggered signed evidence review | 09–10 verified locally; 11 partial (same Prompt 08 execution gap) |
| 12 | Approval-gated Red Team coordination & import-graph candidate tracing (`securelen.red`) | Implemented and verified locally (single-owner model) |
| 13 | Blue Team lifecycle, deterministic priorities, offline OSV linking, remediations & safe DefectDojo JSON export | Implemented and verified locally (offline advisory IDs; no DefectDojo server) |
| 14 | Offline remediation playbooks, opt-in grounded AI port & scoped offline fix retests | Implemented and verified locally (`UnavailableProvider` default) |
| 15 | Authorized ZAP lab report import with containment, expiry, budgets & redaction | Report import implemented; live dynamic execution deferred |
| 16 | React 19 dashboard, accessible state views, SVG/table dependency graph & `/api/v1/reports` | Implemented and verified via SSR tests, Biome lint & Vite build |
| 17 | Security hardening fixes, full E2E journey test & reproducible scope-selection benchmark | Implemented and verified locally (scope selection only) |
| 18 | Deployment templates, SBOM generator, operational runbook, user/demo guide & academic report | Implemented (see [DEPLOYMENT.md](DEPLOYMENT.md) open production gates) |

## Threats to validity and limitations

- **No live scanner speedup or recall claim**: The Prompt 17 benchmark evaluates scope selection only; live Semgrep, Gitleaks and OSV-Scanner execution on connected repositories was not performed.
- **Static import graph limits**: Import edges capture syntactic file dependencies only, not runtime calls, reflection, dynamic imports or data flow.
- **Single-process warm measurement**: Benchmark timings exclude Git network I/O, worker queueing, container startup and large-repository scaling.
- **External trust assumptions**: Live GitHub App integration, production scanner sandboxing, multi-user RBAC, dynamic lab isolation, distributed storage locking, target-host DB privilege verification and Redis 7.4 licensing remain open prior to production deployment.
