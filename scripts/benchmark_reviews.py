"""Paired local measurements of scope selection and signed fixture report review."""

import argparse
import csv
import json
import platform
import resource
import statistics
import sys
import tempfile
import time
import tracemalloc
from collections import Counter
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import networkx
from benchmark_cases import POLICY, PRIOR, commit, corpus, packet
from benchmark_comparison import _materialize, _to_view
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.assessments import evidence
from app.graph.analysis import VERSION
from app.impact.changes import decode
from app.impact.scope import select_scopes
from app.scanners.contracts import SEMGREP, TOOLS
from app.sync.engine import ancestry
from app.sync.git import Git
from app.sync.storage import Limits

MODES = ("full", "changed_only", "dependency_aware")


def cpu_ms():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return 1000 * (time.process_time() + usage.ru_utime + usage.ru_stime)


def stats(samples):
    return {
        name: round(fn(samples), 6)
        for name, fn in (("min", min), ("median", statistics.median), ("max", max))
    }


def profile(tasks, repeats):
    """Warm each task once. Rotate the starting mode. Trace memory separately."""
    names = list(tasks)
    samples = {name: [] for name in names}
    results = {name: task()[0] for name, task in tasks.items()}
    for i in range(repeats):
        pivot = i % len(names)
        for name in names[pivot:] + names[:pivot]:
            cpu = cpu_ms()
            start = time.perf_counter_ns()
            result, phases = tasks[name]()
            wall = (time.perf_counter_ns() - start) / 1e6
            samples[name].append({"wall_ms": wall, "cpu_ms": cpu_ms() - cpu, **phases})
            if result != results[name]:
                raise RuntimeError(f"unstable benchmark result for {name}")
    metrics = {}
    for name, rows in samples.items():
        tracemalloc.start()
        try:
            tasks[name]()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        metrics[name] = {field: stats([r[field] for r in rows]) for field in rows[0]}
        metrics[name]["parent_peak_python_bytes"] = peak
    return results, metrics


def measure(fn, repeats):
    # Views contain NetworkX objects, so keep only their final values.
    last = None

    def task():
        nonlocal last
        last = fn()
        return None, {}

    _, metrics = profile({"stage": task}, repeats)
    return last, metrics["stage"]


def compare(git, base, target):
    relation = ancestry(git, base, target)
    changes = decode(git.diff_status(base, target), git.limits) if base else []
    return relation, changes


def select(mode, files, changes, old, new, history):
    if mode == "dependency_aware":
        reasons = set() if history == "LINEAR" else {"history_" + history.lower()}
        _, scopes = select_scopes(
            files, changes, old, new, PRIOR if old else set(), reasons
        )
        scope = scopes[SEMGREP.name]
        return (set(scope.selected), scope.mode, scope.reasons), {}
    selected = evidence.scope(SEMGREP, files)
    if mode == "changed_only":
        selected.intersection_update(c.current_path for c in changes)
    return (selected, "FULL" if mode == "full" else "DIAGNOSTIC", []), {}


def replay(cfg, scan, hashes, base_hashes, carry):
    start = time.perf_counter_ns()
    bundle, _ = evidence.read(cfg, scan)
    if set(bundle.carried_hashes) != carry or any(
        base_hashes.get(p) != h or hashes[p] != h
        for p, h in bundle.carried_hashes.items()
    ):
        raise ValueError("inconsistent carried evidence")
    reviewer = evidence.Review(bundle, hashes, carried=carry)
    timings = {"read_verify_ms": (time.perf_counter_ns() - start) / 1e6}
    tools = {}
    observations = set()
    for tool in TOOLS:
        start = time.perf_counter_ns()
        result = reviewer.collect(tool)
        timings[tool.name + "_review_ms"] = (time.perf_counter_ns() - start) / 1e6
        tools[tool.name] = {
            "requested": len(result.requested),
            "confirmed": len(result.confirmed),
            "excluded": len(result.excluded),
            "state": result.state,
            "reason": result.reason,
        }
        if tool == SEMGREP:
            observations = {item.path for item in result.observations}
    return (tools, observations), timings


def evaluate(case, root, git, base, base_hashes, old, cfg, key, repeats):
    target = root / case.name
    hashes = _materialize(target, case.files)
    sha = commit(git.path, target, base if case.history == "LINEAR" else None)
    reference = None if case.history == "NONE" else base
    (relation, changes), diff_cost = measure(
        lambda: compare(git, reference, sha), repeats
    )
    if relation != case.history:
        raise RuntimeError("unexpected fixture ancestry")
    new, graph_cost = measure(lambda: _to_view(sha, target, hashes), repeats)
    files = set(hashes)
    source = evidence.scope(SEMGREP, files)
    tasks = {
        m: partial(select, m, files, changes, old if reference else None, new, relation)
        for m in MODES
    }
    plans, selection_cost = profile(tasks, repeats)
    review_tasks = {}
    carried = {}
    for index, mode in enumerate(MODES):
        selected, decision, _ = plans[mode]
        carried[mode] = source - selected if decision == "TARGETED" else set()
        scan = packet(case, sha, hashes, selected, carried[mode], root, key, index + 10)
        review_tasks[mode] = partial(
            replay, cfg, scan, hashes, base_hashes, carried[mode]
        )
    results, review_cost = profile(review_tasks, repeats)
    modes = {}
    for mode in MODES:
        selected, decision, reasons = plans[mode]
        tools, observed = results[mode]
        modes[mode] = {
            "decision": decision,
            "reasons": reasons,
            "selected": len(selected),
            "carried": len(carried[mode]),
            "outside_selection": sorted(source - selected),
            "missed_affected": sorted(case.affected - selected) if reference else None,
            "observed_labels": sorted(observed),
            "missed_vs_full": sorted(results["full"][1] - observed),
            "false_positive_labels": sorted(observed - case.positives),
            "missed_positive_labels": sorted(case.positives - observed),
            "tools": tools,
            "selection": selection_cost[mode],
            "signed_review": review_cost[mode],
        }
    return {
        "base": reference,
        "target": sha,
        "history": relation,
        "changes": [vars(c) for c in changes],
        "files": len(files),
        "source_files": len(source),
        "positive_labels": sorted(case.positives),
        "affected": sorted(case.affected) if reference else None,
        "diff": diff_cost,
        "target_graph": graph_cost,
        "modes": modes,
    }


def run(repeats=5, extra_files=0):
    if not 1 <= repeats <= 30:
        raise ValueError("repeats must be in 1..30")
    if not 0 <= extra_files <= 1000:
        raise ValueError("extra_files must be in 0..1000")
    base_files, cases = corpus(extra_files)
    key = Ed25519PrivateKey.generate()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        cfg = SimpleNamespace(
            assessment_inbox=str(root),
            assessment_policy_digest=POLICY,
            assessment_public_key=key.public_key().public_bytes_raw().hex(),
        )
        git = Git(root / "cache", Limits(_env_file=None))
        hashes = _materialize(root / "base", base_files)
        base = commit(git.path, root / "base")
        old, base_cost = measure(lambda: _to_view(base, root / "base", hashes), repeats)
        rows = {
            case.name: evaluate(case, root, git, base, hashes, old, cfg, key, repeats)
            for case in cases
        }
    decisions = Counter(
        row["modes"]["dependency_aware"]["decision"] for row in rows.values()
    )
    return {
        "protocol": "synthetic-review-v1",
        "repeats": repeats,
        "warmups": 1,
        "extra_files": extra_files,
        "host": platform.system() + " " + platform.machine(),
        "extractor": VERSION,
        "networkx": networkx.__version__,
        "policy": POLICY,
        "tools": {
            t.name: {"version": t.version, "sha256": t.sha256, "modes": t.modes}
            for t in TOOLS
        },
        "baseline_graph": base_cost,
        "decision_counts": dict(decisions),
        "cases": rows,
        "limitations": [
            "Warm local synthetic coverage and report handling only. No scanner or database execution.",
            "Labels are fixture records, not vulnerability detections. No native incremental mode.",
            "Memory excludes native and child allocations. Stage timings exclude packet creation.",
        ],
    }


def table(report):
    """Portable per-case summary. JSON retains paths, state reasons and full ranges."""
    for name, case in report["cases"].items():
        for mode, result in case["modes"].items():
            row = {
                "extra_files": report["extra_files"],
                "repeats": report["repeats"],
                "case": name,
                "mode": mode,
                "target": case["target"],
                "history": case["history"],
                "decision": result["decision"],
                "fallback": "|".join(result["reasons"]),
                "sources": case["source_files"],
                "selected": result["selected"],
                "carried": result["carried"],
                "affected": len(case["affected"]) if case["base"] else None,
                "missed_affected": len(result["missed_affected"])
                if case["base"]
                else None,
                "labels": len(result["observed_labels"]),
                "missed_vs_full": len(result["missed_vs_full"]),
                "positive_labels": len(case["positive_labels"]),
                "missed_positive": len(result["missed_positive_labels"]),
                "false_positive": len(result["false_positive_labels"]),
            }
            for tool, values in result["tools"].items():
                row[tool + "_state"] = values["state"]
                row[tool + "_confirmed"] = values["confirmed"]
            for stage in ("diff", "target_graph", "selection", "signed_review"):
                metrics = case[stage] if stage in case else result[stage]
                for field, values in metrics.items():
                    if isinstance(values, dict):
                        row[stage + "_" + field] = values["median"]
                        if field == "wall_ms":
                            row[stage + "_min_ms"] = values["min"]
                            row[stage + "_max_ms"] = values["max"]
                    else:
                        row[stage + "_" + field] = values
            yield row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repeats", type=int, choices=range(1, 31), default=5, metavar="1..30"
    )
    parser.add_argument(
        "--extra-files", type=int, choices=range(1001), default=0, metavar="0..1000"
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Write a compact summary instead of detailed JSON",
    )
    args = parser.parse_args()
    report = run(args.repeats, args.extra_files)
    if args.csv:
        rows = list(table(report))
        writer = csv.DictWriter(sys.stdout, fieldnames=rows[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    else:
        print(json.dumps(report, sort_keys=True, indent=2))
