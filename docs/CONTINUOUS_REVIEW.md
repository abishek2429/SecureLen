# Push-triggered evidence review

Prompt 11 connects a verified push to review of existing, independently signed evidence. The service stores an attempt and waits for a trusted reviewer. It does not run scanners, create reports or automatically parse submitted code. The workflow is opt-in and assumes the same private worker and reviewer trust boundary as [full review](FULL_ASSESSMENT.md).

## Configuration

1. Configure [signed pushes](GITHUB_INTEGRATION.md#push-webhooks), synchronization, a single Beat scheduler and [full evidence review](FULL_ASSESSMENT.md#configuration). Keep migration b73e0126ca42 or later. No new migration is needed.
2. Set ASSESSMENT_CONTINUOUS=true on the application, workers and Beat. Set ASSESSMENT_FULL_REFRESH_DAYS to the maximum age of a complete full review, 1–90 days, default 7. Restart those processes. Both the existing review poll and the new refresh task use securelen.baseline. No new worker or broker is needed.
3. Leave ASSESSMENT_FILE_LOCAL_POLICY_DIGEST blank to require fresh full evidence. For an independently approved file-local policy, follow the [impact configuration](CHANGE_IMPACT.md). Prepare both graph versions separately under the [parser restrictions](SECURITY_MODEL.md#static-import-analysis) before submitting a packet that uses earlier evidence. In the absence of that isolation use controlled fixtures only.
4. To disable new push and periodic reviews, set ASSESSMENT_CONTINUOUS=false and restart. Keep the configured review worker running to mark pending push and periodic attempts cancelled. Initial, manual and already required full fallback reviews remain separate.

## Trigger and freshness

A verified push that synchronizes a new current head on a monitored branch with a baseline queues a PUSH attempt in the synchronization transaction. A delivery sharing a job with a manual fetch can also trigger it. Historical targets, deletions and a head already equal to the baseline cannot start a new push review. A branch without a baseline still needs initial full evidence. The repository lock and branch version prevent replay from creating repeated push attempts. Use manual full review for recovery after terminal failures.

The queue starts with FULL scope and records the expected baseline scan ID. The operator can inspect the owner-only [scan endpoints](API_DESIGN.md#full-assessment-review). A packet must arrive within the existing 24-hour window. Only after signature verification does the worker compare the trusted commit and synchronized target, read the versioned graphs and recalculate the [per-tool inventories](CHANGE_IMPACT.md). It rejects a changed branch version, baseline, grant or head. No queued plan counts as assessment coverage.

Every five minutes Beat offers up to 20 active monitored branches a PERIODIC full review if the last eligible full review is too old. A branch needs a current available synchronized snapshot and an existing baseline. Pending work suppresses refresh, and periodic requests are limited to one per branch per day. Incremental reviews never reset the full-review deadline. A missed deadline prevents further reuse. A queued refresh alone cannot renew trust. Set the policy digest again when approved rules or intelligence data change.

## Signed packet

A normal [full packet](FULL_ASSESSMENT.md#evidence-contract) remains valid. For PUSH only, the trusted reviewer may additionally sign both of these top-level fields inside the same envelope.

| Field | Meaning |
|---|---|
| baseline_scan | Exact expected eligible branch scan UUID from coverage_details |
| carried_hashes | Nonempty map of repository-relative paths to lowercase SHA-256 hashes, limited to 20,000 entries. The reviewer attests that prior file-local evidence remains applicable to these unchanged files |

The carried set must equal the entire complement of the proposed Semgrep subset within supported source files. Every hash must match both the prior stored file identity and the current leased snapshot. The worker requires a compatible policy, signer, detector set, tool artifacts, eligible prior packet, unexpired full review, linear ancestry and both graphs without disqualifying gaps. The prior [receipt](FULL_ASSESSMENT.md#evidence-receipts) must match its stored manifest and observations, with the same local owner, connection and installation. Older baselines without this provenance require full renewal. Include only fresh selected units in the Semgrep report. Never declare carried paths as report exclusions or fresh observations. Gitleaks still needs complete snapshot attestation and OSV still needs all supported dependency roots. Signing keys stay outside SecureLen.

A verified reuse decision changes the attempt to INCREMENTAL and pins base_commit_id. Each tool's confirmed count covers fresh evidence only. The carried count is separate. The worker keeps prior evidence references and selection reasons privately. Gaps, missing reports, invalid packets and stale results cannot advance trust. A signed reuse request inconsistent with the recomputed scope, hashes or freshness fails with full_review_required and queues a separate FULL_FALLBACK attempt if still current. Supply fresh evidence for its new ID. Invalid signatures and wrong baseline bindings fail without automatic retries. Previously unobserved findings retain their status and last observation. No resolution is inferred.

## Verification limits

Run `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_continuous.py` from backend with Docker. Tests exercise signed synthetic events, mocked GitHub, local Git histories, disposable services and synthetic pre-redacted packets. Report provenance still depends on the external reviewer. Live App delivery, a production evidence producer, parser isolation, scanner recall and performance gains remain unverified.
