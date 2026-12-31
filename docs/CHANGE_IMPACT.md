# Change detection and impact review

This operator command compares the monitored branch's trusted assessment with its synchronized head. It answers two questions. Which files changed or depend on changed modules? Which existing report inventories should a reviewer examine? The output is advisory. It cannot start a scan, certify coverage, resolve findings or advance the baseline.

## Run

Use the same restricted worker, database, storage and GitHub authorization as [import graph preparation](IMPORT_GRAPHS.md). Keep repository inputs within the [parser isolation requirements](SECURITY_MODEL.md#static-import-analysis). Obtain the local branch UUID from the owned synchronization job. From backend, with the database migrated through b73e0126ca42, run

```sh
uv run python -m app.graph "$BRANCH_ID"
uv run python -m app.impact "$BRANCH_ID"
```

The first command prepares or backfills the graphs. The second reads persisted graphs and can run independently. A missing graph forces full review. If a historical snapshot was evicted and a graph is unavailable, use [exact historical recovery](REPOSITORY_SYNC.md) before retrying graph preparation.

Review defaults to the full supported inventory. Only for a reviewed file-local rule policy, set ASSESSMENT_FILE_LOCAL_POLICY_DIGEST to the SHA-256 of that policy. It must equal both ASSESSMENT_POLICY_DIGEST and the trusted scan's policy digest. Keep the setting blank for rules requiring wider context. The [evidence policy](FULL_ASSESSMENT.md) must cover tool versions, rules, intelligence data and freshness requirements. Update the digest on changes. The command cannot inspect external policy contents or independently establish data freshness.

Output is private JSON. It includes branch version, baseline scan ID, base and target SHAs, target snapshot digest, ancestry, policy, graph availability and extractor version. Protect paths as tenant metadata. Never forward this output to public logs or treat paths as commands or trusted filesystem inputs.

## How to read the result

- **changes** records ADDED, MODIFIED, DELETED and RENAMED paths between exact Git trees. An absent side is null. Type changes count as modifications. Rename detection uses Git's 50% similarity heuristic with the exhaustive search limited to 200 candidates. Large rewrites may appear as deletion plus addition. Both sides still contribute to impact. No source, patches or line ranges are retained.
- **impact** maps surviving paths to reasons. Start with current additions, modifications and rename destinations. Follow importers transitively from old names and removals in the baseline graph and new names and additions in the current graph. Modifications seed both. Map old rename paths to their new names. Include surviving last-observed locations of open, confirmed, reopened or under-review findings on this branch. Follow forward imports for context in both revisions. Each traversal visits a node at most once. Removed files remain in the diff.
- **review** separates evidence inventories by tool. Each entry includes mode, reasons, selected paths and exclusions grouped by tool support or candidate selection. FULL covers the supported inventory only. TARGETED identifies a proposed subset. UNAVAILABLE means no supported inputs. None of these states measures executed coverage.
- **limitations** identifies incomplete snapshots, binary content and unsupported input types known to the adapter. An empty list cannot establish completeness. Check the graph diagnostics and per-tool reasons as well.

| Evidence | Selection |
|---|---|
| Semgrep | Consider affected supported source files only under a matching approved file-local policy. Otherwise request all supported source evidence. |
| Gitleaks | Always account for the entire current snapshot. No commit-range or Git history assurance. |
| OSV-Scanner | Always include every supported requirements.txt across the tree. Other dependency manifests need separate review. No deduction about new advisories from an unchanged diff. |

Semgrep widens on missing or incompatible policy, artifact or coverage metadata, missing graphs, unresolved edges, unsupported files, inventory disagreements, shared configuration or access-control names, non-source changes, absent usable changes or broad impact. The unsupported-file marker for an unchanged requirements.txt belongs to dependency review. This is the only graph-gap exception. The provisional broad-impact threshold is half of supported source files. Name matching and this threshold are conservative heuristics for evaluation. Import graphs cannot prove runtime independence.

## Consistency and failure handling

If A is trusted, B and C were only synchronized and D is current, compare A to D. LINEAR means A is an ancestor of D, including reachable merges. NON_LINEAR still reports the tree difference and requires full review. NONE means no trusted scan, SAME means the trusted revision is current and UNAVAILABLE means missing history. Those cases also retain full review. An empty changes list alone says nothing about whether comparison succeeded.

The command verifies the current grant and provider head, holds a shared lease, validates the snapshot fingerprint and checks cache identity, Git configuration and object integrity before diffing. It requests NUL-delimited paths with external diff drivers and text conversion disabled. Checks for unsafe paths and limits from synchronization remain active. A corrupt cache, invalid target, invalid diff, revoked grant or stale head aborts the operation. A missing cache allows full review of a verified snapshot without a diff.

Before persisting changes the command rechecks provider access, locks the local connection and branch and compares the original version, baseline and target. An external change after that check remains possible. Never reuse a report without fresh validation. Matching stored changes are reusable. Conflicting historical rows abort publication. No report selection is written as an executed scan target.

## Verification

Run `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_impact.py` with Docker. Tests use synthetic Git histories, mocked GitHub and disposable services. Comparisons against full inventories measure selection only. Scanner recall, performance and live delivery require separate evaluation under the [comparison protocol](PROJECT_SCOPE.md#comparison-protocol).
