# Full assessment evidence review

Prompt 08 supports an opt-in review of **existing signed scanner evidence** against an exact synchronized snapshot. A trusted reviewer outside SecureLen supplies already produced, redacted reports. SecureLen verifies their identity and scope, stores observations and can publish a branch baseline. It does not discover vulnerabilities on connected repositories or run the Prompt 07 test harness on submitted code. Automatic scanner execution remains outstanding. No graph coverage is claimed.

## Configuration

1. From backend run `uv run alembic upgrade head`. Keep the [GitHub App](GITHUB_INTEGRATION.md), [repository synchronization](REPOSITORY_SYNC.md) and one [Beat scheduler](GITHUB_INTEGRATION.md#push-webhooks) configured. Use the same broker, database and task timeout across processes.
2. Choose an independent, authorized evidence reviewer. Configure ASSESSMENT_PUBLIC_KEY with its raw Ed25519 public key as 64 lowercase hex characters and ASSESSMENT_POLICY_DIGEST with the SHA-256 of the approved policy in the same encoding. Set both on the API, synchronization worker, Beat and review worker. The policy should identify approved rules, supported files, tool and data versions, freshness requirements and permitted exclusions. The private signing key stays outside SecureLen. Missing or malformed settings disable new automatic scheduling. Restart after rotation and reissue stale requests under the new trust settings.
3. On the review worker set ASSESSMENT_INBOX to an absolute private directory separate from source storage and the checkout. Use mode 0700, a dedicated trusted writer and read-only worker access. Give the worker access to the same private SYNC_ROOT, shared file locks, GitHub configuration and encryption keys as the repositories worker. Keep the inbox outside web roots, logs and public backups.
4. From backend run `uv run celery -A app.worker:worker worker -Q securelen.baseline --concurrency=1 --loglevel=INFO`. Restart existing services. The dedicated worker needs no Docker socket or scanner executable. One Beat tick every ten seconds offers a claim of one due review. Monitor queue age and terminal failures. Readiness alone does not check this queue.

## Workflow

- A successful synchronization of the monitored current head without a baseline schedules FULL in the same transaction as the synchronized revision. Historical and snapshot-only jobs cannot schedule it. Owners can request a full review manually, including for already synchronized branches. Active requests for the same branch version and revision coalesce under the repository lock.
- GET the owner-scoped review to obtain IDs, exact SHA, snapshot digest and policy digest. A missing packet leaves the attempt queued with a one-minute recheck. Requests expire after 24 hours. Polling uses PostgreSQL row locks and SKIP LOCKED. An interrupted running attempt fails after TASK_TIMEOUT plus 60 seconds. Correct the cause and request a fresh attempt. Never relabel old evidence for a new attempt.
- The worker checks current local authority, verifies the packet signature before JSON decoding, checks identifiers and validates the snapshot under a shared reader lease. It compares reports with eligible files and records per-tool progress. GitHub installation authority, owner, current head and local connection are checked again before publication.
- The final transaction locks local ownership, repository, branch and attempt, checks the expected version and persists file metadata, targets, findings, occurrences and outcome. Only COMPLETED with COMPLETE coverage can move baseline_scan_id. A subsequent GitHub change between provider verification and local commit cannot be excluded by a local transaction. Synchronization must reconcile later pushes.
- Missing reports, invalid artifacts and tool failures cannot certify coverage. A partial review can preserve valid observations. A stale or unauthorized attempt is cancelled. No absent observation resolves an existing finding. A baseline describes policy coverage at a revision and may contain open findings.

## Evidence contract

The reviewer atomically places `<scan-uuid>.signed` in the inbox, mode 0600, regular file only. The file is at most 8 MiB including a **64-byte raw Ed25519 signature** over the remaining exact UTF-8 JSON bytes. No separator or base64 wrapper. Preserve the exact serialization. No HTTP endpoint accepts report uploads, keys or trust decisions. The reviewer must redact sensitive values before writing. Retain and remove packets according to the operator's private retention policy. The worker does not copy them into PostgreSQL or delete the originals.

| Signed JSON field | Required value |
|---|---|
| scan, branch, repository | Exact internal UUID strings from the review |
| commit, snapshot, policy | coverage_details.sha, snapshot and policy respectively |
| reports | Object keyed by semgrep, gitleaks and osv-scanner. Each value follows the report contract below |

| Report field | Meaning |
|---|---|
| version, artifact | Pinned version and lowercase artifact SHA-256 from the [component register](THIRD_PARTY_COMPONENTS.md#prompt-07-fixture-artifacts) |
| detectors | Approved detector ID list, at most 5,000 per tool. Derive from reviewed policy independently of raw output |
| exit_code, body | Original integer exit code and redacted native JSON serialized as a string, at most 1 MiB per report. Preserve fields required by the [adapter](SCANNER_ARCHITECTURE.md#contract) |
| exclusions | Optional array of repository-relative paths. Exclusions block complete coverage |
| verified_file_coverage, reviewed_hashes | Gitleaks requires an explicit true attestation and an independent map of every reviewed relative path to lowercase SHA-256 of its exact bytes. Without both the result stays partial |

A signature authenticates a reviewer statement. SecureLen cannot independently verify external execution, rule selection or data freshness. Sign only reviewed, authorized evidence with actual execution records. Never sign the checkout's inventory as a substitute for per-file execution evidence. Never use test keys, marker rules or the synthetic advisory for a real baseline.

## Coverage limits

Require all three reports. Semgrep covers .py, .js, .jsx, .ts, .tsx, .mjs and .cjs files. Gitleaks requires whole-snapshot evidence. OSV currently supports PyPI requirements.txt manifests only. Missing applicable inputs, recognized unsupported manifests such as package.json, binaries, limited snapshots and omitted units prevent complete coverage. Manifest detection is conservative but cannot recognize all ecosystems or indirect inputs. An external reviewer must withhold approval for unsupported scope. No Git history, runtime, graph, data-flow or universal security assurance is implied.

## Verification

From backend run `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_assessments.py`. Tests use ephemeral signing keys and synthetic JSON, local Git, mocked GitHub, disposable PostgreSQL and Redis, and a Celery Beat tick and worker. They verify persistence behavior without certifying a real repository. Live GitHub, external evidence production and production isolation remain unverified.

## Continuous review extension

The [optional push workflow](CONTINUOUS_REVIEW.md) reuses this packet format and adds signed carry information only for eligible PUSH attempts. Manual, periodic, initial and fallback full packets must supply fresh coverage. In all modes the recognized but unsupported .mts and .cts input types prevent full credit.

## Evidence receipts

The owner can call `GET /api/v1/scans/{scan_id}/evidence` with the usual bearer session. The API returns the scan ID, state and four nullable SHA-256 digests. Use `packet_digest` to compare the exact signed file, including its signature, with the private reviewer archive. The signer digest fingerprints the lowercase hex public key text. The policy digest identifies the configured policy. The receipt digest checks consistency of the persisted review. Detector lists, private paths and report bodies stay out of this response.

| State | Interpretation and action |
|---|---|
| PENDING | Queued or running. Wait for publication. |
| INCOMPLETE | Failed, cancelled, partial or limited. Check the scan's coverage and failure fields. |
| UNAVAILABLE | Complete review without a receipt, including earlier history. Request a new full review. |
| MISMATCH | The checksum or recorded revision disagrees with stored evidence. Preserve history and investigate before relying on the result. |
| HISTORICAL | Internally consistent, but the local grant, monitored head, trusted baseline, reviewer or policy has changed or is unavailable. |
| CURRENT | Consistent for the current locally authorized and synchronized branch baseline. Individual findings still require fresh coverage. |

Only CURRENT and HISTORICAL return digest values. Inspection uses local state without contacting GitHub. A new push that has yet to reach SecureLen may change the remote head.

### What the receipt checks

After signature verification and the final authorization check, each complete tool result must match the job, snapshot, policy and exact requested and confirmed paths. Only Semgrep can subtract explicitly carried files. Publication writes a format 1 checksum and per-tool detector hashes to private scan metadata in the baseline transaction. The checksum binds the attempt, repository, branch, owner, installation, connection time, revisions, manifest, trust settings, packet, coverage, carry information and observed scanner, detector, path and line spans. Inspection reconstructs the manifest and observations from PostgreSQL. Mutable triage decisions remain independent.

This checksum detects inconsistent records. Anyone with unrestricted database write access could recompute it. Retain original signed packets separately for independent audit. SecureLen verifies the reviewer's signature at intake and relies on the reviewer for external execution evidence. A receipt alone cannot establish that a repository is secure.

### Using evidence for a retest

Use the current baseline on the same branch, at least as recent as the last observation. Require the original detector in the signed tool inventory and explicit targets with fresh tool coverage for every historical path. File presence, carried credit, a renamed or deleted path, and an empty findings list alone cannot establish a fix. Request a fresh full review for missing coverage. Cases where a path no longer exists need separate review. If another transaction is updating the grant or branch, verification declines the change. Retry after the update finishes.
