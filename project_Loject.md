# SecureLen — What the project does and how it works

SecureLen helps a project owner track security findings as a GitHub repository changes. It keeps a history for each monitored branch, identifies which files a change could affect, and checks whether new evidence is strong enough to update that history or verify a fix.

The research question is **how much work can we safely reuse after a code change?** Reviewing every file on every push can repeat work. Reviewing only edited files can miss an unchanged caller that now behaves differently. SecureLen uses Git history, file dependencies and prior findings to decide where fresh evidence is needed. If it cannot justify a smaller review, it asks for full coverage.

**Current implementation.** SecureLen can synchronize authorized repositories, compare revisions, check signed reports, maintain branch baselines and track remediation. An authorized external reviewer supplies the reports. Automatic scanner execution on connected repositories remains deferred. In the dashboard, a *scan* is a recorded assessment attempt. A queued scan can be waiting for evidence.

## A change from the developer's point of view

Imagine a project with three Python files linked by imports.

```text
consumer.py  ──imports──▶  core.py  ──imports──▶  shared.py
```

A developer changes only `core.py`. Git identifies that edit, but the reviewer also needs to understand who uses the changed code and what the code relies on. Another file, `demo.py`, has an unresolved finding from an earlier review.

| File | Why SecureLen includes it in the proposed review |
|---|---|
| `core.py` | The developer edited it directly. |
| `consumer.py` | It imports the changed module, so its behavior could be affected. |
| `shared.py` | The changed module imports it. It provides context for the review. |
| `demo.py` | An earlier finding still needs attention, even though this file did not change. |

This example comes from the project's [synthetic repository](backend/tests/test_impact.py) and [two-push test](backend/tests/test_continuous.py). The fixture contains 20 Python files and one dependency manifest. With compatible policy, complete graphs and signed evidence, the test expects four freshly reviewed Python files and 16 unchanged files with reusable evidence. Secret detection still accounts for all 21 files, and dependency review still covers the manifest.

Those numbers describe **evidence coverage in a controlled test**. They cannot tell us how long real scanners would take or how many findings they would detect.

## How the system fits together

```mermaid
flowchart TD
    Owner["Project owner"] --> UI["React dashboard"]
    UI --> API["FastAPI application"]
    GitHub["GitHub App"] -->|Signed push| API
    API --> DB[("PostgreSQL")]
    API --> Queue["Redis task queues"]
    Beat["Celery Beat scheduler"] --> Queue
    Queue --> Workers["Celery workers"]
    Workers -->|Authorized read| GitHub
    Workers --> Storage["Private Git cache and snapshots"]
    Workers --> DB
    Reviewer["Authorized external reviewer"] -->|Signed reports| Inbox["Private evidence inbox"]
    Inbox --> Workers
    Operator["Trusted operator"] --> Graph["Import graph preparation"]
    Storage --> Graph
    Graph --> DB
```

SecureLen uses one modular Python backend. The API and background workers share the same models and services. They run in separate processes so the browser can check a job's progress without keeping a request open during synchronization or review.

| Component | Responsibility |
|---|---|
| [React and TypeScript dashboard](frontend/src/App.tsx) | Presents projects, connections, branch progress, findings, reviews, graphs and reports. Vite builds the frontend and Tailwind CSS supplies styling. |
| [FastAPI application](backend/app/api.py) | Validates requests, identifies the signed-in user, checks access and delegates work to application services under `/api/v1`. |
| [PostgreSQL and SQLAlchemy](backend/app/models.py) | Preserve ownership, commit history, review attempts, branch baselines, findings, occurrences and audit records. Alembic manages schema changes. |
| [Celery and Redis](backend/app/worker.py) | Deliver background jobs. Celery Beat schedules recurring work, including checks for pending reviews. PostgreSQL retains the durable job state. |
| [Private repository storage](backend/app/sync/storage.py) | Holds Git objects and snapshots outside the application checkout. The database records file identities and hashes so it can refer to exact content without storing a full source copy in every scan. |

## 1. The owner connects a repository

The owner signs in, creates a project, then opens **Settings** to authorize GitHub, choose an installation, select a repository and branch, and confirm authority to assess it.

SecureLen checks two different permissions.

- **SecureLen ownership** determines who can see or change the project and its repositories, scans, findings and reports. Knowing a record's ID grants no access.
- **GitHub authority** determines whether the linked GitHub identity can authorize assessment of this specific repository. SecureLen verifies the App installation, repository access, administrator permission and explicit consent. A repository can appear in discovery even when the user lacks permission to connect it.

The App needs read-only Metadata and Contents permissions. SecureLen uses immutable GitHub IDs to recognize renames. A transfer to another owner requires renewed authorization. Disconnecting disables local monitoring and preserves history without uninstalling the App for other repositories.

The local account uses Argon2id password hashing. The dashboard keeps short-lived access credentials in memory and renews the session through a rotating HttpOnly cookie. GitHub user credentials are encrypted on the server. Installation tokens are short-lived.

## 2. SecureLen records the exact code revision

A Git commit SHA identifies a particular revision. On connection, SecureLen records the selected branch's observed SHA and queues synchronization. A worker rechecks permission, fetches the branch into a private bare Git repository and prepares a snapshot for the pinned commit. It records commit metadata and parent links, including merge parents.

The worker treats repository content as untrusted data. It does not run the submitted application, install its dependencies or execute its build scripts. It checks storage integrity and validates the snapshot before publishing the result.

A branch can have several different revisions in progress at once.

| Term | What it means |
|---|---|
| Observed head | The latest commit SecureLen has seen on GitHub for this branch. |
| Synchronized commit | The branch revision the worker successfully retrieved and recorded locally. |
| Assessment attempt | The revision a review targeted, even if the review is still queued, failed or incomplete. |
| Complete assessment | An attempt that finished with complete coverage for the declared policy. Older complete assessments remain in history. |
| Trusted baseline | The specific accepted scan the branch currently uses for comparison. Its record identifies the commit and the evidence behind that decision. |

For example, suppose **A** is the trusted baseline. SecureLen fetches **B**, but its review is incomplete. A new push brings **C**. Once C is synchronized, the comparison runs from **A to C**. Comparing only B to C could omit changes that arrived in B and never received complete review.

## 3. A full review establishes the first baseline

When signed review is configured, the first eligible synchronization can queue a full assessment. An owner can also request a full review of an available, synchronized head. Each attempt gets a unique ID.

1. An authorized reviewer supplies a redacted report package through a private inbox. It identifies the repository, branch, attempt, commit, snapshot and approved policy.
2. A worker verifies the Ed25519 signature with the configured public key. The reviewer keeps the private signing key outside SecureLen. A report signed for another attempt cannot be replayed simply by renaming the file.
3. Tool adapters check the expected versions, artifacts, detectors, file scope, exclusions and report format. An empty findings list alone says nothing about which files the tool examined.
4. The worker rechecks repository access, the current head and the branch version. It stores targets, observations and the outcome. Only a complete, authorized result can advance the baseline in the same database transaction.

| Evidence source | What the review covers |
|---|---|
| Semgrep | Static checks on supported Python and JavaScript/TypeScript source files. An approved file-local policy can permit reuse on later pushes. |
| Gitleaks | Secret detection across the current snapshot. Complete credit requires independently signed file coverage and matching content hashes. Git history is outside this claim. |
| OSV-Scanner | Dependency advisory evidence for every supported PyPI `requirements.txt` manifest. Support for JavaScript source analysis does not imply support for npm dependency analysis. |

A full review requests the entire supported scope. It can still finish with partial coverage. Missing evidence, unsupported dependency formats or limited snapshots can prevent a complete result. The previous baseline stays in place. A first attempt that fails leaves the branch without a trusted baseline.

## 4. A push triggers a fresh comparison

When push delivery and continuous review are enabled, GitHub sends a webhook. SecureLen verifies the signature over the original request bytes, checks the delivery ID for duplicates and matches the event to authorized monitored branches. A worker verifies the actual GitHub head before accepting the synchronized revision. Redelivery should reuse the recorded work.

A push review starts with full scope. An operator can preview the impact calculation before a reviewer prepares the evidence package. The worker waits up to 24 hours for the signed package. After checking the signature, it independently recalculates the scope using two sources of information.

**Git identifies what changed.** SecureLen compares the trusted and target trees, preserving old and new paths for additions, modifications, deletions and renames. A heavily rewritten file can appear as a deletion and an addition. The old path still matters because other files may have depended on it.

**Import graphs identify what else may be affected.** A trusted operator prepares graphs for the relevant revisions. Python's AST parser and Tree-sitter for JavaScript and TypeScript extract static imports. NetworkX represents each file as a node and each resolved import as an arrow from importer to dependency. Workers can use the stored graphs during review. Graph preparation is currently an explicit operation. Use controlled fixtures until the parser has an isolated execution environment for untrusted inputs.

SecureLen follows arrows backwards to find direct and indirect importers. It uses the old graph to recover relationships lost through deletion or renaming and the new graph to find current callers. It also includes surviving locations of unresolved findings and follows imports forwards for context. Cycles stop when traversal reaches files it has already visited.

The graph describes file relationships. Runtime behavior, computed imports and framework-specific module resolution can remain uncertain. A proposed file list is a review plan. Only accepted evidence can establish coverage.

### When can a review be incremental?

A file-local rule makes its decision from the contents of a single file. Only a policy explicitly approved for that behavior can qualify for narrower Semgrep coverage. It checks ancestry, both graphs, the approved policy, the prior receipt, the reviewer, the connection, tool compatibility and the age of the last full review. The reviewer must identify exactly which files are carried forward. Each carried file's hash must match the old and current snapshots.

| Situation | Decision |
|---|---|
| A small source change has complete dependency information and compatible signed evidence | Accept fresh coverage for the selected files and record carried coverage separately. |
| A graph is missing, imports are unresolved, history diverges, or shared configuration or access-control files change | Require a full review. |
| The proposed subset reaches at least half of supported source files | Require a full review under the current conservative threshold. |
| A signed reuse request fails the scope, hash or freshness checks | Reject the reuse attempt and queue a separate full fallback when the branch remains eligible. |
| Access is revoked, the signature is invalid or a newer head supersedes the attempt | Stop the affected attempt and preserve the trusted baseline. |

Gitleaks and OSV still require their full supported inventories. By default, a full review is due again after seven days. Incremental reviews do not extend that deadline.

## 5. Findings stay traceable across commits

A **finding** is the ongoing issue tracked on a branch. An **occurrence** records where one review observed it. SecureLen groups observations using the scanner, detector and file path within the branch. A line-number change can preserve the finding's identity. A rename can create a different identity, so the absence of the old path cannot prove a fix.

- **Red Team review** lets an authorized reviewer approve a bounded examination of stored evidence and trace possible entry points through imports. A candidate path still needs review. This workflow performs no live attack.
- **Blue Team triage** tracks severity, priority, status, occurrences and remediation. A finding can move through review and confirmation, be marked as a false positive, or be resolved and later reopened.
- **Remediation guidance** uses offline playbooks by default. Optional AI suggestions require an approved provider and data-sharing controls. The default installation has no live AI provider and applies no patches automatically.
- **Dynamic assessment** can import an authorized OWASP ZAP lab report under configured limits. These records stay separate from the static branch baseline. SecureLen does not launch a live dynamic test.

### How SecureLen verifies a fix

A complete signed review creates an evidence receipt. The owner can inspect it through `GET /api/v1/scans/{scan_id}/evidence`. The service checks stored file hashes and observations against the receipt, then checks the active connection, branch head, baseline, reviewer key and policy. The response exposes status and digests without raw reports.

A retest needs the current baseline on the same branch, a review at least as recent as the last observation, the original detector, and fresh coverage of every historical path. Each path must be an explicit target. A carried file or a file merely present in the snapshot cannot satisfy that requirement.

| Retest outcome | Meaning |
|---|---|
| `VERIFIED_FIXED` | The required checks passed and the finding was absent. The user can explicitly request resolution. |
| `STILL_PRESENT` | Current evidence observed the finding again. A linked remediation fails verification and a previously resolved finding can reopen. |
| `INCONCLUSIVE` | Evidence is missing, stale, incomplete or outside the required scope. The finding and remediation keep their existing states. |

In the opening example, both later reviews report no new occurrences. The test checks that the original finding in `demo.py` remains open and its history still points to the first review. **Updating a branch baseline and closing an individual finding are separate decisions.**

The signature authenticates the reviewer's statement. The receipt helps detect inconsistent stored records. Independent confirmation of external scanner execution still depends on the reviewer's original records.

## 6. What the dashboard can tell you

Use **Overview** to check synchronization, then **Commits & Scans** to compare the observed head with the trusted baseline. Use **Findings** to inspect a specific issue's history and retest a proposed fix. The dependency graph shows known file relationships and reports gaps. **Report** summarizes findings, branch state and full versus incremental work. Owners can export JSON or a one-way DefectDojo report.

For the academic evaluation, compare full review, changed-files-only selection and dependency-aware selection on the **same revision** with the same rules and advisory data. Count fresh and carried files separately. Check which findings each approach retains, what it misses and when it falls back. Measure scanner execution, evidence processing and queue time separately. A smaller selection alone cannot establish equivalent detection or a speed improvement.

## Where to read more

| Question | Project reference |
|---|---|
| How do I start the system and use the dashboard? | [README](README.md) and [user guide](docs/USER_GUIDE.md) |
| How do I authorize and synchronize a repository? | [GitHub integration](docs/GITHUB_INTEGRATION.md) and [repository synchronization](docs/REPOSITORY_SYNC.md) |
| How does SecureLen decide which files matter? | [Import graphs](docs/IMPORT_GRAPHS.md), [change impact](docs/CHANGE_IMPACT.md) and [selection logic](backend/app/impact/scope.py) |
| What qualifies as evidence? | [Full assessment](docs/FULL_ASSESSMENT.md), [continuous review](docs/CONTINUOUS_REVIEW.md) and [receipt checks](backend/app/assessments/receipts.py) |
| How are records protected and retained? | [Security model](docs/SECURITY_MODEL.md), [database design](docs/DATABASE_DESIGN.md) and [API contracts](docs/API_DESIGN.md) |
| What has been verified? | [Project state](docs/PROJECT_STATE.md) and [evaluation methods and limitations](docs/EVALUATION_AND_HARDENING.md) |

Local verification uses synthetic Git histories, mocked GitHub responses, signed test evidence and controlled scanner fixtures. Live GitHub delivery, automatic scanning of connected repositories and production isolation remain open verification or implementation work.
