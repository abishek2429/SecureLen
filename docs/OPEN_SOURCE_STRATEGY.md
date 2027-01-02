# Open-source-first decisions · Prompt 06A

Start with the narrowest maintained interface that meets a measured need. Preserve existing services and prefer a library or a pinned executable in a restricted worker over another deployed platform. Research and record alternatives, migration and rollback costs before adding custom infrastructure. ADOPT selects a design direction pending the release gate below. No candidate was installed or executed in 06A.

[Evidence and attribution register](THIRD_PARTY_COMPONENTS.md) records official repositories, dates, versions, advisory examples and licenses for every row. Each repository's linked README describes the interface. Cost is estimated deployment / integration effort (L low, M moderate, H high), not measured resource use. Local means self-hostable after provisioning. Cloud checks below are proposed fixture tests, not completed verification.

| Component | Decision | Interface, scope and limits | Operation, cost and proposed check |
|---|---|---|---|
| Semgrep CE | ADOPT conditionally | Python and JS/TS CLI JSON or SARIF. Explicit file targets for local rules. Baseline filtering does not prove reduced work or complete inter-file flows | Local pinned rules, disable metrics and remote configs. CPU and RAM scale with rules and code. M/M compare full and targeted fixtures |
| Gitleaks | ADOPT | CLI JSON or SARIF, directory and Git history modes. Commit ranges need ancestry and deletion checks. Snapshot results cannot attest to history | Local binary L/M. Synthetic dummy markers and redaction tests. Upstream says feature complete, security fixes only. Reassess at pin time |
| OSV-Scanner | ADOPT | CLI JSON, lockfile or dependency-root analysis. Re-evaluate the entire affected ecosystem and refresh intelligence independently of source changes | Local with [offline databases](https://google.github.io/osv-scanner/usage/offline-mode/), otherwise external requests. M/M disk and freshness tests on frozen manifests |
| Bandit | OPTIONAL | Python AST CLI JSON, file scope, overlaps CE. Add only for a demonstrated Python coverage gap | Local L/L compare matched fixtures and duplicate findings |
| Trivy | DEFER | CLI JSON, SARIF or SBOM. Filesystem, dependency and secret overlap. Consider if image or IaC coverage becomes required | M/M database downloads and cache. Isolated offline fixture only after supply-chain review |
| Tree-sitter | ADOPT | Native parser and syntax tree with edit reuse. No import resolution by itself | Local M/M trusted language binaries. Compare clean and edited trees under memory caps |
| py-tree-sitter | ADOPT | Python binding to the same parser. Trees are in-process objects. Pin compatible grammar ABIs | Local L/M wheel and malformed-file tests. Avoid a second standalone parser service |
| tree-sitter-language-pack | REJECT for current scope | Many native grammars and cache/download behavior for three target languages. Overlaps direct bindings | M/H additional binary trust surface. Review each grammar and native loading advisory before reconsidering. No runtime downloads |
| Grimp | DEFER | Python package import graph API. Package discovery assumes importable layouts. No general arbitrary snapshot or call graph guarantee | Local L/M. Prefer standard ast import nodes first. Never put repository packages on worker import paths. Revisit against isolated package-layout fixtures |
| dependency-cruiser | ADOPT conditionally | Node CLI JSON dependency edges. Refresh module graph on resolver changes. No runtime call graph | Local M/M. Pin Node and CLI, forbid repository JS configuration and package installation. Test aliases, unresolved imports and missing dependencies offline |
| NetworkX | ADOPT | Python directed graph and reverse edges. Mutable in memory, no durable revision semantics | Local L/L. Measure RAM on cyclic fixtures. Bound node and edge counts |
| ARTEX | REFERENCE ONLY | Task and evidence concepts below. Asset and exploration graphs are not static import graphs | Self-hosted H/H with agent, model and sandbox infrastructure. Document review only |
| DefectDojo | DEFER | REST imports and reimports, structured findings and deduplication. Duplicates current persistence | Self-hosted H/H with separate data, queues and identity. Contract-test mocked export if required |
| ZAP | DEFER to 15 | Automation Framework or local API, JSON reports. Runtime scope is an approved application, not a Git diff | Self-hosted JVM and optional browser H/H. Isolated lab only. Pin add-ons and disable unsolicited downloads |
| Juice Shop | OPTIONAL | Node training target for ZAP. Provides no scanner report or incremental engine | Self-hosted M/M disposable isolated instance only. No public exposure, production data or external targets |
| openai/skills | REFERENCE ONLY | Deprecated catalog. Directory-specific text and scripts, no scanning API or coverage semantics | L/L inspect individual terms offline. Prefer local skills. Never bulk-install |
| openai/codex-security | REFERENCE ONLY | CLI, TypeScript SDK and Action. Model-backed workflows overlap orchestration. No assumed stable coverage or reproducibility | H/H inference provider and data governance required. Review SDK types offline. No automated agents or unapproved code egress |

## Licensing and provenance gate

Use the [CE licensing guide](https://semgrep.dev/docs/licensing/) and [Semgrep Rules License](https://semgrep.dev/legal/rules-license/). The LGPL-2.1 engine does not confer rights to Registry content. Do not ship or serve Semgrep-maintained rules under internal-use terms to third parties without explicit rights. Exclude proprietary products and rules by default. Admit only reviewed independent rules or project-authored rules with recorded source, license, hash, modification and hosting rights. No auto configuration. If no rules clear review, report unavailable coverage.

Before any adoption resolve an exact version, immutable commit or digest and verify trusted checksums and upstream attestations where available. Validate platform compatibility and dependencies in isolation. Review GitHub advisories, OSV and release notes for the precise artifact and dependencies. Repository advisory pages alone miss ecosystem issues. Trivy's published supply-chain incident and the pack's native-loading advisory warrant explicit provenance and patch checks. Require an owner, test fixture, rollback pin and update cadence. Never run an unverified installer or a repository's config. Separately review Gitleaks rules, individual grammar licenses, OSV upstream database attribution and redistribution terms, ZAP add-ons, models and datasets. No external upload by default.

## ARTEX boundary

The [community continuation](https://github.com/BaaRai/ARTEX#readme) describes task coordination, linked asset and exploration graphs, scoped egress, human approval gates, proof-linked findings and retests. Borrow the distinctions between planned action, authorization, recorded attempt, sanitized proof and reviewer decision. Reports should retain proof strength and original observations across retests. A static code edge needs source revision, location and confidence of its own. No separable parser or evidence library was validated. Keep model suggestions outside policy enforcement and require explicit human approval before any later lab activity. Published workspace and scope advisories reinforce independent enforcement. Do not install, fork, embed agents or copy code.

The AGPL-3.0 license entails distribution obligations and section 13 requires users interacting remotely with a modified version to be offered its corresponding source. Combining code can broaden obligations. Require license review of derivative boundaries, compatibility, notices and source delivery before any source reuse. No project license change.

## DefectDojo boundary

Keep SecureLen authoritative for branch fingerprints, occurrences, coverage and decisions. [Reimport](https://docs.defectdojo.com/import_data/import_intro/reimport/) can close missing findings by default. Only consider one-way export for a demonstrated external triage need. Bind each tenant, project, branch and tool to isolated destination products and tests, use scoped credentials and stable external IDs, disable cross-tenant deduplication, and explicitly set close_old_findings=false. Never infer resolution from import absence. Require replay, partial-report and isolation tests, especially given the product-boundary advisories. No second service now.

## Research contribution

Reuse tools for observations. SecureLen owns revision-aware impact, per-tool work selection, orchestration, evidence correlation and conservative branch publication. Compare equal revisions, versions and intelligence snapshots against full runs. Record wall time, CPU, peak memory, selected versus processed files, supported coverage, missed findings, reviewed false positives and fix-verification accuracy. Report denominators and uncertainty. No claim of speedup or novelty precedes evaluation.

## Later candidates from the master plan

Defer UI selection to 16. Evaluate shadcn/ui for accessible controls, React Flow for dependency views and Recharts for measured comparisons against the existing React stack. Compare accessibility, graph size, bundle cost and testability before adding any package. Consider WebGoat only as an alternative isolated lab fixture in 15 if Juice Shop cannot cover a needed scenario. See [candidate evidence](THIRD_PARTY_COMPONENTS.md#later-lab-and-ui-candidates). No additional service or runtime dependency is needed for this handoff.

## Push delivery

Prompt 06 reuses Python hmac and GitHub's [documented delivery contract](GITHUB_INTEGRATION.md#push-webhooks), PostgreSQL conflict handling and Celery Beat. A second broker or webhook relay would add another credential and payload boundary. The built-in scheduler requires a running Beat process and introduces polling delay. No new package or license was added.

## Prompt 07 verification

The [lab](SCANNER_ARCHITECTURE.md) reuses three pinned upstream CLIs and Pydantic for JSON validation. Native Semgrep avoids a second Python environment but its experimental mode requires version-specific tests. Gitleaks does not establish coverage from JSON alone. OSV's offline database permits a synthetic advisory without sending dependency information externally. Recheck [artifact pins and rights](THIRD_PARTY_COMPONENTS.md#prompt-07-fixture-artifacts) on updates. No application package was added.

## Prompt 08 review

Reuse the installed cryptography Ed25519 verifier, Pydantic report adapters, snapshot reader, SQLAlchemy transactions and existing Beat scheduler. The [signed evidence workflow](FULL_ASSESSMENT.md) adds a trusted external reviewer requirement. No additional package, signing service or application-host scanner is installed.

## Prompt 09 import analysis

Reuse Python ast, [pinned Tree-sitter bindings and two grammars](THIRD_PARTY_COMPONENTS.md#prompt-09-import-graph-dependencies), NetworkX and the existing manifest and relationship tables. Direct grammar bindings operate on bytes without loading submitted packages or configuration. The adapter only maps supported import syntax to candidate paths in a fixed manifest. Leave ambiguous or unsupported decisions explicit. Defer dependency-cruiser until package-resolution coverage justifies an additional Node runtime and filesystem policy on workers. Grimp still assumes importable package layouts. See [supported relationships](IMPORT_GRAPHS.md#coverage). Version changes create a separate graph and require backfill. The prior lock and extractor can still read their own graphs.

## Prompt 10 change impact

Reuse the restricted [Git diff](https://git-scm.com/docs/git-diff) adapter for machine-readable rename detection, existing revision and evidence contracts and NetworkX [multi-source breadth-first layers](https://networkx.org/documentation/stable/reference/algorithms/generated/networkx.algorithms.traversal.breadth_first_search.bfs_layers.html). Another Git binding would duplicate the cache and process controls. A graph server would add an unnecessary trust boundary. SecureLen owns the [review policy](CHANGE_IMPACT.md), branch fencing and mapping of historical paths. No additional dependencies.

## Prompt 11 evidence orchestration

Reuse PostgreSQL row locks and due timestamps, existing Celery Beat, Redis and the baseline worker. Reuse the Ed25519 packet verifier and [impact service](CHANGE_IMPACT.md) for the [continuous review contract](CONTINUOUS_REVIEW.md). A separate workflow service would split publication and recovery across two durable stores. The trade-off is polling latency and explicit worker capacity limits. The current implementation depends on external evidence and does not establish scanner execution.

## Prompt 20 GitHub verification

Reuse the fixed-origin HTTPX client, App JWT authentication and SQLAlchemy ownership query. GitHub's read-only REST summaries can confirm delivery responses but cannot establish which local connection synchronized a commit. The [operator CLI](GITHUB_INTEGRATION.md#verify-a-designated-test-installation) joins these records without a new SDK, HTTP endpoint, payload store or additional service. The bounded summary window and lack of live verification remain explicit limits.

## Browser verification

Use [Playwright for Python](https://playwright.dev/python/docs/intro) in the optional test group. It reuses the pytest fixtures and supports role-based locators, OAuth interception and download checks. [Selenium](https://www.selenium.dev/documentation/webdriver/) also supports Chromium, but would require different driver and interception setup. Vitest remains useful for fast component checks. The browser journey exercises actual cookies, redirects and events across the API boundary. Keep the [test dependency](THIRD_PARTY_COMPONENTS.md#browser-test-tools) out of runtime builds. Recheck the browser and bindings together on upgrades and restore the previous lock and browser pair if compatibility regresses.

## Local deployment rehearsal · Prompt 25

Reuse Docker Compose profiles, libpq SCRAM password generation through the locked psycopg package, Alembic and PostgreSQL's native grant, dump and restore tools. This keeps bootstrap and migration credentials out of application processes without adding another service. The [deployment build inputs](THIRD_PARTY_COMPONENTS.md#deployment-build-inputs) record image provenance limits. Preserve existing data and credentials when evaluating an upgrade. The new first-run bootstrap is for a dedicated fresh database.

## Local HTTPS sessions · Prompt 27

Reuse the Vite preview proxy, Playwright, cryptography and the host's NSS tools for the [isolated browser check](EVALUATION_AND_HARDENING.md#local-https-sessions). This preserves real certificate and hostname checks without a persistent local CA or another ingress service. The temporary NSS database makes this test Linux-specific. See [test tool provenance and advisory](THIRD_PARTY_COMPONENTS.md#https-browser-test-tools). Production ingress verification remains a separate release gate.

## Browser session coordination · Prompt 28

Use browser-native [Web Locks](https://developer.mozilla.org/en-US/docs/Web/API/Web_Locks_API) for exclusive cookie changes and [BroadcastChannel](https://developer.mozilla.org/en-US/docs/Web/API/Broadcast_Channel_API) for sign-in and sign-out notifications. Reuse PostgreSQL row locking and the existing session UUID for authoritative checks. This avoids an extra session service or persisted browser credentials. See [browser boundaries and fallbacks](SECURITY_MODEL.md#browser-session-boundaries). No package, schema or license change.
