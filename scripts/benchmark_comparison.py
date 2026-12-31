"""Reproducible synthetic scope-selection comparison benchmark (Prompt 17).

Compares full, changed-files-only and dependency-aware review inventories using
SecureLen's real import-graph analyzer and impact-scope selector on a
deterministic Python + JS/TS corpus. No live scanners or AI providers are run;
results measure scope selection only, never scanner recall or production speedup.
"""

import hashlib
import json
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

import networkx as nx

from app.graph.analysis import analyze
from app.graph.service import View
from app.impact.changes import Delta
from app.impact.scope import select_scopes
from app.scanners.contracts import SEMGREP

FILE_LOCAL_POLICY = "a" * 64


def _build_corpus() -> tuple[dict[str, bytes], dict[str, bytes]]:
    base = {
        "shared/auth.py": b"def check(user):\n    return bool(user)\n",
        "routes/admin.py": b"from shared.auth import check\n",
        "routes/profile.py": b"from shared.auth import check\n",
        "web/client.ts": b"import { fmt } from './util';\nexport const x = fmt;\n",
        "web/util.ts": b"export function fmt(v: string) { return v; }\n",
        "web/view.tsx": b"import { x } from './client';\nexport const V = x;\n",
        "requirements.txt": b"example==1.0\n",
    }
    for i in range(14):
        base[f"modules/mod_{i:02d}.py"] = f"VALUE = {i}\n".encode()

    target = dict(base)
    target["shared/auth.py"] = b"def check(user):\n    return user is not None\n"
    target["web/util.ts"] = b"export function fmt(v: string) { return v.trim(); }\n"
    target["modules/mod_00.py"] = b"VALUE = 100\n"
    return base, target


def _materialize(root: Path, files: dict[str, bytes]) -> dict[str, str]:
    hashes = {}
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        hashes[rel] = hashlib.sha256(content).hexdigest()
    return hashes


def _to_view(sha: str, root: Path, files: dict[str, str]) -> View:
    analysis = analyze(root, files, False)
    graph = nx.DiGraph()
    graph.add_nodes_from(files)
    for src, dst, line in analysis.edges:
        if not graph.has_edge(src, dst):
            graph.add_edge(src, dst, lines=set())
        graph[src][dst]["lines"].add(line)
    return View(sha, nx.freeze(graph), analysis.parsed, dict(analysis.gaps))


def run_benchmark() -> dict:
    base_files, target_files = _build_corpus()
    changes = [
        Delta("MODIFIED", "shared/auth.py", "shared/auth.py"),
        Delta("MODIFIED", "web/util.ts", "web/util.ts"),
        Delta("MODIFIED", "modules/mod_00.py", "modules/mod_00.py"),
    ]
    # Ground-truth affected source units for the synthetic edits above.
    ground_truth_affected = {
        "shared/auth.py",
        "routes/admin.py",
        "routes/profile.py",
        "web/util.ts",
        "web/client.ts",
        "web/view.tsx",
        "modules/mod_00.py",
    }

    with tempfile.TemporaryDirectory() as tmp:
        base_dir = Path(tmp) / "base"
        target_dir = Path(tmp) / "target"
        base_hashes = _materialize(base_dir, base_files)
        target_hashes = _materialize(target_dir, target_files)

        tracemalloc.start()
        t0 = time.perf_counter()
        base_view = _to_view("1" * 40, base_dir, base_hashes)
        target_view = _to_view("2" * 40, target_dir, target_hashes)
        graph_ms = round((time.perf_counter() - t0) * 1000, 3)

        source_files = {
            p
            for p in target_hashes
            if p.endswith((".py", ".ts", ".tsx", ".js", ".jsx"))
        }
        changed_only = {
            c.current_path for c in changes if c.current_path in source_files
        }

        t1 = time.perf_counter()
        impact, scopes = select_scopes(
            set(target_hashes),
            changes,
            base_view,
            target_view,
            set(),
            set(),
        )
        scope_ms = round((time.perf_counter() - t1) * 1000, 3)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        dep_selected = set(scopes[SEMGREP.name].selected)
        return {
            "mode": "scope_selection_only_no_live_scanners",
            "corpus": {
                "total_files": len(target_hashes),
                "source_files": len(source_files),
                "changes": len(changes),
                "ground_truth_affected": len(ground_truth_affected),
            },
            "timings_ms": {
                "graph_extraction_both_revisions": graph_ms,
                "impact_scope_selection": scope_ms,
            },
            "peak_python_bytes": peak_bytes,
            "comparisons": {
                "full": {
                    "selected": len(source_files),
                    "denominator": len(source_files),
                    "missed_vs_ground_truth": sorted(
                        ground_truth_affected - source_files
                    ),
                },
                "changed_files_only": {
                    "selected": len(changed_only),
                    "denominator": len(source_files),
                    "missed_vs_ground_truth": sorted(
                        ground_truth_affected - changed_only
                    ),
                },
                "dependency_aware": {
                    "selected": len(dep_selected),
                    "denominator": len(source_files),
                    "mode": scopes[SEMGREP.name].mode,
                    "fallback_reasons": list(scopes[SEMGREP.name].reasons),
                    "missed_vs_ground_truth": sorted(
                        ground_truth_affected - dep_selected
                    ),
                    "impact_paths": sorted(impact),
                },
            },
            "limitations": [
                "Synthetic Python + JS/TS corpus; does not measure real scanner execution time or recall.",
                "Single-process warm-cache run; production variability and I/O are excluded.",
                "File-local policy assumed approved solely for comparison; whole-snapshot tools retain full scope.",
            ],
        }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2, sort_keys=True))
