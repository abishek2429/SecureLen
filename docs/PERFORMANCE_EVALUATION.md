# Performance evaluation · Prompt 23

**Dependency-aware review reduced the number of files selected for fresh review.** Across six comparable edits it covered all 14 expected affected file instances while selecting 25 of 126. A changed-files-only policy selected seven and missed seven affected instances. Preparing the import graph cost much more than selecting files or processing the signed reports. These results do not establish a scanner speedup.

[Measured rows](benchmarks/review-comparison.csv) · [Protocol](PROJECT_SCOPE.md#comparison-protocol) · [Cases and expected paths](../scripts/benchmark_cases.py) · [Measurement code](../scripts/benchmark_reviews.py)

## Reproduce the measurements

Use a Linux development checkout with Git and the locked backend environment. The benchmark accepts only bounded counts. It writes fixed synthetic fixtures to a temporary directory, builds Git objects without refs, and discards its ephemeral signing key. It needs no database, account, reviewer credentials, scanner installation or network service. Run from the project root.

```sh
cd backend
uv run --locked pytest -q tests/test_benchmark.py
out=$(mktemp -d)
for n in 0 200; do
  PYTHONHASHSEED=0 uv run --locked python ../scripts/benchmark_reviews.py \
    --repeats 9 --extra-files "$n" --csv > "$out/$n.csv"
done
cat "$out/0.csv" > "$out/paired.csv"
tail -n +2 "$out/200.csv" >> "$out/paired.csv"
echo "$out/paired.csv"
```

Omit `--csv` to retain JSON with commit pairs, tool pins, policy digest, changed paths, expected sets, omissions, coverage reasons, baseline graph timing and ranges. The CSV contains 11 cases × three strategies × two sizes. Compare by size, case and mode. Several scenarios intentionally share the same target tree or SHA. Wall times and allocations vary across runs.

## Experiment

Each case starts independently from a common Python, JavaScript and TypeScript fixture with 21 source files and one manifest. The larger variant adds 200 unchanged Python files without imports. All three modes see the same target per case. A fixed file-local policy and two paths with prior observations are assumed for comparisons with history. This isolates scope selection from operational eligibility checks.

- **Full** requests every supported source path. It is the reference for comparing reported observations.
- **Changed only** requests the surviving changed source paths from the Git diff. Remaining paths are explicit exclusions. Its source report is partial, or unavailable when there are no selected paths. This diagnostic mode cannot establish trust.
- **Dependency aware** uses SecureLen's selector with both import graphs, the decoded Git diff, ancestry and prior paths. It requires unchanged hashes for carried files. Unexpected carry or a changed signature fails the run. No carried path counts as freshly confirmed.

For each plan, the harness constructs a signed statement with synthetic reports, then calls the application signature reader and report adapters. Only the Semgrep inventory varies. The Gitleaks fixture supplies separately attested hashes for the entire snapshot and the OSV fixture lists one manifest. The three pinned contracts support snapshot mode only. There is no native incremental arm. **Zero files were run through scanner binaries in the paired experiment.** The CSV's confirmed counts describe what the fixture reports attest to. These packets never publish receipts, resolve findings or update a baseline.

## Selection and omissions

Counts below are for the smaller corpus. Each selected file is counted once per scenario. The six rows have a targeted decision and completed source report in the dependency-aware arm. The larger corpus gives identical changed-only and targeted counts.

| Edit | Source files | Expected affected | Changed only | Missed by changed only | Dependency aware | Carried |
|---|---:|---:|---:|---:|---:|---:|
| Local Python edit | 21 | 1 | 1 | 0 | 3 | 18 |
| Transitive TypeScript edit | 21 | 4 | 1 | 3 | 6 | 15 |
| Addition | 22 | 1 | 1 | 0 | 3 | 19 |
| Rename and update import | 21 | 4 | 2 | 2 | 6 | 15 |
| Deletion and update importer | 20 | 3 | 1 | 2 | 5 | 15 |
| Remove a positive label | 21 | 1 | 1 | 0 | 2 | 19 |
| **Total** | **126** | **14** | **7** | **7** | **25** | **101** |

The TypeScript edit illustrates the difference. Changing `util.ts` also affects `client.ts`, `view.tsx` and `page.js` through imports. The targeted plan includes all four plus two prior paths. Deletion uses the old graph to identify surviving importers. In the larger corpus the targeted plan carries 1,301 of 1,326 instances across the same six cases.

### All 11 decisions at each size

- **Four full reviews** include one initial review with no baseline and three fallbacks in ten cases with history. Editing shared authentication, changing the manifest or comparing unrelated histories each prevents reuse.
- **Seven targeted decisions** include six completed fixture reviews and one deliberately incomplete source report. The incomplete case returns partial in all three arms despite containing observations. It is excluded from the six-case timing and comparison tables.
- **Across all decisions**, including the partial case, the dependency-aware plan selects 112 of 231 instances on the small corpus and 912 of 2,431 on the larger one. It misses zero of 19 expected affected paths across the ten cases with a comparison base. Changed-only misses nine. Missing history has no affected-path denominator. A manifest-only change has zero expected source paths and still requires full review.

### What the labels test

Expected affected paths and expected positive labels are specified independently in each case. A harmless substring rule also matches a deliberately negative control. This makes the full reference imperfect by design. Counts below use the same six cases at either size. Observations are counted by path within each case.

| Mode | Observations | Missing vs full | Positive labels retained | False positives against labels |
|---|---:|---:|---:|---:|
| Full | 13 | 0 | 7/7 | 6 |
| Changed only | 2 | 11 | 2/7 | 0 |
| Dependency aware | 13 | 0 | 7/7 | 6 |

Changed-only omits the negative control on all six edits, which explains its zero false positives. The fix case removes a positive marker and rechecks its path. This tests record selection and report handling. It cannot establish real-world vulnerability recall, precision or fix accuracy.

## Local costs

Measured 2026-12-31 on Linux x86-64 with a two-CPU quota and 8 GiB memory limit, Git 2.56.1, Python 3.12.14, NetworkX 3.7 and the locked `imports-v1` extractor. Each task warmed up once, then ran nine times in one local process with warm filesystem caches. The starting strategy rotated each repetition. Corpus sizes ran serially. Values are the median of the six case medians in milliseconds. The range spans all 54 wall samples for signed review in each row.

| Extra files | Strategy | Select wall | Select CPU | Signed review wall | Review CPU | Review wall range |
|---:|---|---:|---:|---:|---:|---:|
| 0 | Full | 0.004 | 0.005 | 0.839 | 0.849 | 0.535–6.874 |
| 0 | Changed only | 0.004 | 0.005 | 0.895 | 0.900 | 0.531–6.681 |
| 0 | Dependency aware | 0.132 | 0.133 | 0.994 | 0.999 | 0.507–8.052 |
| 200 | Full | 0.021 | 0.023 | 2.786 | 2.792 | 1.588–20.348 |
| 200 | Changed only | 0.022 | 0.023 | 2.903 | 2.882 | 1.508–9.334 |
| 200 | Dependency aware | 0.813 | 0.815 | 2.753 | 2.600 | 1.488–11.615 |

Git ancestry and diff cost 11.75 / 11.24 ms for the small / larger corpus. Target graph preparation took 120.43 / 151.10 ms. Preparing the baseline graph once took 116.04 / 127.48 ms. These stages are recorded separately. Repeated stage columns in the CSV belong to the same case. A full review alone would not require the graph to select all files.

For the smaller targeted arm, signature reading and carry checks took 0.474 ms. Processing the Semgrep, Gitleaks and OSV statements took 0.072, 0.057 and 0.098 ms respectively. On the larger corpus the corresponding values were 0.986, 0.111, 0.272 and 0.604 ms. Independent medians do not sum to a total. Whole-snapshot work and checking every carried hash limit potential savings even when very few files need fresh review.

CPU includes the Python process and completed child processes. A separate untimed `tracemalloc` pass measured peak new Python allocations in the parent. Dependency-aware selection used about 8.4 / 28.6 KiB, target graph preparation about 4 MiB and signed review about 8 MiB in either size. These figures exclude pre-existing graphs, native allocations and child memory. They cannot size production workers.

## Independent checks and limits

The paired timings exclude fixture creation and signing, remote Git, scanner execution, database I/O, queueing and publication. The small import topology, synthetic policy, repeated data and warm local caches limit generalization. Adding unrelated files measures inventory growth. Dense graphs, dynamic imports, cold starts and parallel workers remain unevaluated. A deployment study would need matched authorized snapshots, approved rules and advisory data, independent finding review and isolated execution budgets.

### Separate executable controls

The [isolated CLI lab](SCANNER_ARCHITECTURE.md) ran six fixed controls with the pinned binaries. Each match produced one expected marker and each clean control produced zero. The times below are one pytest call per case with `--durations=0`. They include version probes, Docker launches, cleanup and adapter checks. Shared fixture setup is excluded. These controls run on different inputs from the paired histories and cannot be used to estimate time saved by targeting.

| Tool | Match (s) | Clean (s) | Coverage reported by the adapter |
|---|---:|---:|---|
| Semgrep CE 1.190.0 | 26.16 | 15.91 | Completed on the fixed input |
| Gitleaks 8.30.1 | 10.68 | 10.25 | Partial in both cases because the JSON lacks a reviewed file inventory |
| OSV-Scanner 2.8.1 | 11.70 | 15.82 | Completed on the single offline test ecosystem |

The separate [Chromium journey](EVALUATION_AND_HARDENING.md#browser-journey) passed all three scripted retest decisions. Existing evidence yielded `STILL_PRESENT`, stale evidence yielded `INCONCLUSIVE` and current complete evidence yielded `VERIFIED_FIXED`. The first two left the finding open. The third resolved it with explicit consent. This checks one synthetic lifecycle with mocked GitHub and signed reports. Live GitHub and operational fix accuracy remain unverified.
