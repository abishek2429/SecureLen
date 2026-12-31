# Scanner adapters

Prompt 07 implements a typed, in-memory adapter and three JSON decoders under [backend/app/scanners](../backend/app/scanners). The only executable runner is a [fixture lab](../backend/tests/test_scanner_lab.py). It generates harmless inputs internally. No API, Celery task or repository path is connected to it. The separate [assessment worker](FULL_ASSESSMENT.md) can persist reviewed evidence from signed reports. It never invokes the fixture runner.

## Contract

- The immutable TOOLS registry identifies CLI versions, artifact hashes, target units, languages, budgets and modes. Only snapshot mode is enabled. Language declarations describe intended compatibility. The executable checks cover only Python, a text marker and a synthetic PyPI manifest.
- The [port](../backend/app/ports.py) accepts a UUID. An injected runner resolves it to an authorized immutable Plan and probes the version and digest. An unknown reference or incompatible artifact blocks execution. Trust in the resolver and its independent artifact verification is essential. A UUID alone conveys no authority.
- Result carries job and tool identity, elapsed milliseconds including the probe, input and policy digests, requested, excluded and confirmed units, a bounded reason code and observations. Only preapproved detector IDs and manifest paths can pass. Positions must be positive and ordered. Severity is optional. Semgrep WARNING maps to MEDIUM and ERROR to HIGH with the original label retained. No raw messages, credentials, package details, match text, snippets or subprocess diagnostics are returned. Keep even sanitized paths private.
- A completed result may have zero observations. Partial indicates a coverage gap. Failed, unavailable, unsupported and timed_out are distinct. Malformed output, inconsistent exit status, more than 2,000 observations or over 1 MiB fail closed. Unconfirmed scope is the requested set minus confirmed units. Never publish trust based on a partial result, including one with matches.
- Semgrep's native experimental CLI uses exit 0 even with matches. Check its embedded version, scanned paths, errors and skipped rules. Gitleaks and OSV use exit 1 for matches and 0 otherwise under the fixed lab settings. Gitleaks JSON lists matches only, so both cases are partial. OSV uses offline all-packages output and a single synthetic ecosystem. Empty inventories lack coverage. A reported file alone cannot prove analysis of every dependency.

## Reproduce the six CLI checks

Use Linux amd64, a local rootless Docker daemon with seccomp, Docker Buildx, several GiB of free disk and the locked backend development environment. Provision the [pinned lab inputs](THIRD_PARTY_COMPONENTS.md#prompt-07-fixture-artifacts) in a private directory outside the checkout using the exact local names below. Pre-pull the documented Debian digest if needed. The test checks the file digests before extraction. It never downloads scanner packages or executes installation scripts.

From backend run

```sh
uv run pytest -q tests/test_scanners.py
SECURELEN_TEST_SCANNER_ARTIFACTS=/absolute/path/to/lab-inputs uv run pytest -q tests/test_scanner_lab.py
```

The second command opts into a local Docker build and six CLI runs plus version probes. Without this variable those checks skip explicitly. The lab generates match and no-match inputs for each CLI. The Python pattern, literal text marker and offline test advisory are test vectors only. None represent detected vulnerabilities or secrets. Tool images and build cache may remain locally. No fixtures or scan results are published.

Containers are non-root with read-only filesystems, no host mounts, no network, no added capabilities, no privilege escalation and no Docker logs. Scratch is a 64 MiB no-exec tmpfs capped at 512 inodes. The static wrapper applies a 6 GiB virtual address limit to accommodate Gitleaks' large virtual reservation. Other limits include 64 processes per UID, 15 CPU seconds per process, 1 MiB per output file and 30 wall seconds per invocation with forced container cleanup on timeout. Go's 256 MiB runtime target is advisory. These controls are for fixed inert fixtures only. Rootless cgroup settings did not reflect requested per-container limits in the development VM. No aggregate memory or CPU guarantee is claimed.

## Future worker requirements

Before consuming untrusted snapshots require a separately approved execution boundary and verified resource enforcement. Keep Docker access out of application processes. Require a trusted resolver, current authorization, immutable commit identity, snapshot leases, reviewed rule and intelligence manifests, validated file inventories and documented retention. No fixture can establish a repository baseline. The following describes the target design.

| Proposed boundary | Inputs and outputs |
|---|---|
| describe | Stable tool ID, adapter revision, engine version, artifact digest, supported languages, target units, native full/diff modes, required context, formats, rule and intelligence versions |
| probe | Check local artifact availability, policy approval, license manifest and supported version. Distinguish unavailable, incompatible and disabled |
| plan | Resolve a trusted job reference to tenant, repository, branch, base and target SHAs, snapshot digest, policy, intended units, exclusions and reasons. Return actual units, widening reasons and required budgets. Reject arbitrary arguments and URLs |
| collect | Accept only the job reference. Reauthorize, lease verified input, execute approved adapter under deadline, return bounded sanitized evidence reference, execution state, measurements and coverage |
| parse and normalize | Validate report format and version before use. Emit tool-independent observations, coverage and diagnostics with source rule IDs and artifact provenance. Reject unsafe paths and unknown schema versions |

Prefer native SARIF 2.1.0 for static results or documented tool JSON. Use CycloneDX for inventory where appropriate, not as a substitute for proof of execution. Keep repository-relative path and optional span, stable rule identity, category, CWE where known, confidence, mapped and original severity, evidence reference, detector version and commit. Keep occurrences separate from persistent fingerprints. Do not key identity solely by line number. Remove secret values, match text, credentials, snippets and sensitive paths before persistence, logging or UI. Retain only allowlisted evidence and restricted references. Never persist a raw secret report.

## Execution and coverage

A nonzero findings exit may be expected by a specific pinned tool. Verify exit semantics, output completeness and parse validity together. Record completed, partial, failed, unavailable, unsupported, timed out or cancelled per adapter. Distinguish policy-denied inputs, resource exhaustion, invalid output and transient failures. Retry only transient, idempotent operations. A crash, empty malformed report or skipped language is not a clean assessment.

Track requested, executed, excluded, unsupported, failed and carried-forward units per scanner and rule set, with reasons, source revision, evidence digest and start/end metrics. Actual execution is distinct from report filtering. Persist a coverage manifest referenced from scan coverage metadata. Only credit carried-forward observations with compatible provenance and verified lack of impact. Required unsupported work or unexplained gaps block publication.

| Tool | First assessment | Later work and widening |
|---|---|---|
| Semgrep CE | Supported files and approved rules | Restrict local rules only when context is complete. Include impacted modules. Re-run broadly for policy, shared authorization or global configuration changes. No complete cross-file taint guarantee |
| Gitleaks | Declare snapshot and history coverage separately | Native revision range only with intact ancestry and proven range coverage. Otherwise use the full applicable history or snapshot. Do not equate file deletion with credential rotation |
| OSV-Scanner | All supported dependency roots and lockfiles | Re-evaluate entire affected workspaces, including inherited manifests. Schedule intelligence refreshes even on unchanged code. Record offline database age |
| ZAP | Separate approved isolated lab plan in 15 | Scope by explicit application and environment approval, never automatically derive a live target from code or URLs |

The [Prompt 10 comparison](CHANGE_IMPACT.md) can propose evidence review inventories for the current snapshot. These estimates carry no proof of execution. Only file-local static evidence can receive a narrower proposal. The other two adapters retain whole-snapshot and whole-manifest scope.

## Publication invariant

After authorized synchronization, first assess all supported inputs, retain findings and evidence and establish a branch-specific baseline only after policy checks. Persist dependency representation when 09 is available. Until then prohibit graph-based narrowing. Backfill or rebuild earlier graphs before incremental use.

For verified pushes compare the exact target with the last trusted baseline. Use old edges for deletions and old names, new edges for additions and new names, both for modifications. Traverse reverse imports including cycles and account for existing findings. File and module imports are neither calls nor data flow. Label unresolved dynamic relationships. Widen per tool for ambiguous ownership, shared authentication, resolver or policy changes, missing history, force pushes, uncertain graphs or incompatible engine, rules or intelligence revisions. Keep periodic full reassessment independent of pushes.

Correlate only proven scope. Preserve untouched observations and their timestamps. Require positive verification of the previously affected unit before resolution. A prior finding absent from a partial result remains open. Persist attempts even when incomplete. Atomically publish sufficient coverage and findings with expected branch version, head and baseline. Reject stale results, including retries of superseded jobs. Red review records evidence and uncertainty. Blue review prioritizes remediation and verifies fixes. Neither review can override missing coverage.

## Isolation and testing

Use a disposable non-root execution boundary with a read-only verified snapshot, no host sockets or credentials, default-deny egress and separate bounded scratch. Use fixed argv, trusted config outside input, no repository plugins, imports, dependency installation or scripts. Enforce CPU, memory, output, process, wall time, disk and inode limits. Kill descendants and clean up on timeout. Docker alone is insufficient. Test fixtures must cover malformed reports, partial units, secret canaries, hostile paths, duplicate delivery, stale jobs, version drift and comparisons with complete runs. No scanner may accept arbitrary task payloads.
