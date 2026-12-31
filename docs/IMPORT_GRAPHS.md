# Commit-specific import graphs

Prompt 09 adds an on-demand operation for a trusted operator. It uses the synchronized revision and the commit of the branch's trusted scan, when one exists. It can backfill an older baseline created by [signed evidence review](FULL_ASSESSMENT.md). It never runs scanners, certifies a revision, changes branch pointers or rewrites scan coverage. No new network endpoint, scheduler or service is required.

## Run and query

Use the [synchronization configuration](REPOSITORY_SYNC.md) on a restricted POSIX worker with access to PostgreSQL, the authorized GitHub App and the same private snapshot storage. Follow the [parser security requirements](SECURITY_MODEL.md#static-import-analysis). From backend, supply the local branch UUID from the owned synchronization job's branch_id, for example from GET /api/v1/repositories/{repository_id}/sync/status in latest. A branch name or a GitHub ID will not work.

```sh
uv sync --locked
uv run alembic upgrade head
uv run python -m app.graph "$BRANCH_ID"
uv run python -m app.graph "$BRANCH_ID" --dependents src/model.ts
uv run python -m app.graph "$BRANCH_ID" --dependents src/model.ts --direct --show-gaps
```

Run once per monitored branch for backfill. Successful output is private JSON keyed by current and, if available, baseline. Each includes the exact SHA, extractor, total files, files submitted to the parser, distinct edge count and gap count. An absent path yields null for dependents. An existing path with no known importers yields an empty list. The default visits all known reverse dependencies, excluding the starting node even through cycles. Use --direct for immediate predecessors. --show-gaps adds paths and line/reason pairs. Protect the output as project metadata.

In backend code, app.graph.service.prepare returns a View per revision. The NetworkX DiGraph points from importing path to imported path. Each edge has a set of one-based source lines. All manifest paths are nodes, including isolated and unsupported files. A module is identified by its resolved repository-relative path within this revision. Distinct imports to the same destination on one line collapse. No function or symbol resolution is implied.

## Publication and recovery

1. Check active account, project, monitoring and connection. Verify the GitHub grant and require the provider head, observed SHA and synchronized commit to agree. Select the baseline from the eligible scan, independently of the last fetch.
2. Reuse matching persisted graph versions. For missing versions hold a shared snapshot lease, check the snapshot fingerprint and inventory and compute file identities. Check the baseline digest when present. Extract each unique commit once. No database transaction remains open while parsing.
3. Recheck provider access after extraction. Lock and revalidate local authority, connection, branch version, head, baseline and snapshot metadata. Publish missing graphs and edges in one transaction, reusing concurrent publications and existing immutable file IDs. Any failure rolls back the new graphs. The existing scanner-only baseline remains intact.
4. An evicted snapshot can still have a cached graph. If a missing graph needs evicted data, use the authorized SNAPSHOT operation for the exact SHA and rerun. Synchronize a moved branch first. Investigate digest mismatches before retrying. Never substitute another revision or treat a missing graph as empty.

## Coverage

- Python ast handles static imports, aliases, relative packages, package initializers and local submodules with the repository root as import root. A from-import can refer to an attribute or submodule. Include the module and any matching child conservatively. Alternate import roots, runtime path changes and dynamic dispatch can produce omissions or extra edges.
- Tree-sitter extracts JS, JSX, TS, TSX, MJS, CJS, MTS and CTS static imports, re-exports, literal require and literal import calls. Resolve relative paths in the manifest, extension and index candidates and common JS-to-TS extensions. Competing paths remain ambiguous. No package installation, tsconfig paths, package exports, bundler configuration or external lookup. Aliased loaders and computed expressions may be missed.
- Gaps record syntax, encoding, oversized, unsupported, ambiguous, unresolved, dynamic and wildcard cases. File-level gaps use line zero. The empty path denotes a limited snapshot. JS syntax errors flag the entire file at line one and may leave recovered edges. Bare packages and standard library imports without local matches stay unresolved. Gap counts are distinct locations per reason. Raw import strings and exception details are omitted.
- These are possible dependencies. Even zero known gaps cannot establish runtime reachability or complete coverage. Consumers must preserve uncertainty, including missing versions, unsupported files and unresolved paths. No change detection or impact decision is made here.

## Limits and verification

Up to 20,000 files, 512 KiB per parsed UTF-8 file, 64 MiB encoded batch, 50,000 distinct output records and 4 MiB output per revision. The subprocess has 512 MiB address space, 20 CPU seconds and a 30-second wall deadline. Batch overflow, malformed output and child failures abort publication. File limits produce explicit gaps. The parent also needs capacity for both graphs and database writes.

Run `SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_graph.py tests/test_database.py` from backend with Docker. Tests use local Git histories, mocked GitHub and disposable services. Live authorization, deployment isolation, large-repository performance and production coverage remain unverified.
