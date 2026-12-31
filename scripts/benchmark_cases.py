"""Fixed, inert local histories and labelled reports for benchmark_reviews.py."""

import json
import os
import subprocess
from dataclasses import dataclass
from types import SimpleNamespace
from uuid import NAMESPACE_URL, UUID, uuid5

from benchmark_comparison import _build_corpus

from app.assessments import evidence, receipts
from app.scanners.contracts import GITLEAKS, OSV, SEMGREP, TOOLS

OLD = "modules/mod_01.py"
CONTROL = "modules/mod_02.py"
LOCAL = "modules/mod_03.py"
PRIOR = {OLD, CONTROL}
LABEL = b"BENCH_LABEL"
POLICY = receipts.digest(
    ["local-label-v1", "example-offline-v1", *(t.sha256 for t in TOOLS)]
)


@dataclass(frozen=True)
class Case:
    name: str
    files: dict[str, bytes]
    affected: set[str]
    positives: set[str]
    history: str = "LINEAR"
    incomplete: bool = False


def corpus(extra_files):
    base, edits = _build_corpus()
    for i in range(extra_files):
        base[f"padding/unit_{i:04d}.py"] = f"VALUE = {i}\n".encode()
    base[OLD] = b"# BENCH_LABEL\nVALUE = 1\n"
    base[CONTROL] = b"# BENCH_LABEL_CONTROL\nVALUE = 2\n"
    base["web/page.js"] = b"import './view.tsx';\n"
    local = {**base, LOCAL: b"# BENCH_LABEL\nVALUE = 30\n"}
    util = "web/util.ts"
    consumers = {util, "web/client.ts", "web/view.tsx", "web/page.js"}
    renamed = dict(base)
    renamed["web/display.ts"] = renamed.pop(util)
    renamed["web/client.ts"] = base["web/client.ts"].replace(b"./util", b"./display")
    removed = dict(base)
    del removed[util]
    removed["web/client.ts"] = b"export const x = 0;\n"
    return base, [
        Case("local", local, {LOCAL}, {OLD, LOCAL}),
        Case("transitive", {**base, util: edits[util]}, consumers, {OLD}),
        Case(
            "add",
            {**base, "added.py": b"# BENCH_LABEL\n"},
            {"added.py"},
            {OLD, "added.py"},
        ),
        Case("rename", renamed, (consumers - {util}) | {"web/display.ts"}, {OLD}),
        Case("delete", removed, consumers - {util}, {OLD}),
        Case("fix", {**base, OLD: b"VALUE = 1\n"}, {OLD}, set()),
        Case(
            "auth",
            {**base, "shared/auth.py": edits["shared/auth.py"]},
            {"shared/auth.py", "routes/admin.py", "routes/profile.py"},
            {OLD},
        ),
        Case("manifest", {**base, "requirements.txt": b"example==2.0\n"}, set(), {OLD}),
        Case("no_baseline", local, set(), {OLD, LOCAL}, "NONE"),
        Case("divergent", local, {LOCAL}, {OLD, LOCAL}, "NON_LINEAR"),
        Case("incomplete", local, {LOCAL}, {OLD, LOCAL}, incomplete=True),
    ]


def commit(cache, root, parent=None):
    """Create reproducible Git objects without creating refs or using user config."""
    env = {
        "PATH": os.environ["PATH"],
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_DATE": "2001-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2001-01-01T00:00:00Z",
    }

    def git(*args):
        return (
            subprocess.check_output(
                [
                    "git",
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=test@example.invalid",
                    *args,
                ],
                cwd=root,
                env=env,
                timeout=15,
            )
            .decode()
            .strip()
        )

    if not cache.exists():
        git("init", "--bare", "--template=", "--object-format=sha1", "-q", str(cache))
    env.update(GIT_DIR=str(cache), GIT_WORK_TREE=str(root))
    git("read-tree", "--empty")
    git("add", "-A")
    parents = ["-p", parent] if parent else []
    return git("commit-tree", git("write-tree"), *parents, "-m", "benchmark")


def packet(case, sha, hashes, selected, carry, inbox, key, attempt):
    """Build an ephemeral reviewer statement. Labels model report records only."""
    scan = SimpleNamespace(
        id=uuid5(NAMESPACE_URL, f"fixture/{case.name}/{sha}/{attempt}"),
        branch_id=UUID(int=1),
        repository_id=UUID(int=2),
        trigger="INITIAL" if case.history == "NONE" else "PUSH",
        coverage_details={
            "sha": sha,
            "snapshot": receipts.digest(hashes),
            "policy": POLICY,
            "baseline_scan": str(UUID(int=3)) if case.history != "NONE" else None,
        },
    )
    matches = [
        {
            "path": path,
            "start": {"line": 1},
            "end": {"line": 1},
            "check_id": "bench-label",
            "extra": {"severity": "INFO"},
        }
        for path in sorted(selected)
        if LABEL in case.files[path]
    ]
    version = case.files["requirements.txt"].decode().strip().split("==")[1]
    bodies = {
        SEMGREP: {
            "version": SEMGREP.version,
            "paths": {"scanned": sorted(selected)},
            "results": matches,
            "errors": ["synthetic_gap"] if case.incomplete else [],
            "skipped_rules": [],
        },
        GITLEAKS: [],
        OSV: {
            "results": [
                {
                    "source": {"type": "lockfile", "path": "requirements.txt"},
                    "packages": [
                        {
                            "package": {
                                "name": "example",
                                "version": version,
                                "ecosystem": "PyPI",
                            }
                        }
                    ],
                }
            ]
        },
    }
    reports = {
        tool.name: {
            "version": tool.version,
            "artifact": tool.sha256,
            "exit_code": 0,
            "detectors": ["bench-label"],
            "body": json.dumps(body, sort_keys=True),
        }
        for tool, body in bodies.items()
    }
    reports[GITLEAKS.name].update(verified_file_coverage=True, reviewed_hashes=hashes)
    if selected:
        reports[SEMGREP.name]["exclusions"] = sorted(
            evidence.scope(SEMGREP, hashes) - selected - carry
        )
    else:
        del reports[SEMGREP.name]
    data = {
        "scan": str(scan.id),
        "repository": str(scan.repository_id),
        "branch": str(scan.branch_id),
        "commit": sha,
        "policy": POLICY,
        "snapshot": scan.coverage_details["snapshot"],
        "reports": reports,
    }
    if carry:
        data.update(
            baseline_scan=scan.coverage_details["baseline_scan"],
            carried_hashes={p: hashes[p] for p in carry},
        )
    body = json.dumps(data, sort_keys=True).encode()
    path = inbox / f"{scan.id}.signed"
    path.write_bytes(key.sign(body) + body)
    path.chmod(0o600)
    return scan
