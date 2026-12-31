"""Only inert local fixture text and disposable repository histories."""

import hashlib
import json
import subprocess
from uuid import UUID

import pytest
from sqlalchemy import select
from test_assessments import baseline, packet, submit
from test_assessments import queued as queued  # noqa: PLC0414
from test_github import integration
from test_storage import commit
from test_sync import config as config  # noqa: PLC0414
from test_sync import fake as fake  # noqa: PLC0414
from test_sync import remote as remote  # noqa: PLC0414
from test_sync import setup as setup  # noqa: PLC0414

from app.assessments import service as reviews
from app.database import session
from app.github.provider import Failure
from app.graph import analysis, service
from app.graph.__main__ import main
from app.models import CodeRelationship, ImportGraph, RepositoryBranch, SourceFile
from app.sync import engine
from app.sync.storage import Limits, Storage, SyncError


def extract(root, sources, limited=False):
    for name, body in sources.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body.encode() if isinstance(body, str) else body)
    hashes = {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in sources}
    return analysis.analyze(root, hashes, limited)


def test_package_and_relative_imports_are_static(tmp_path):
    marker = tmp_path / "should-not-exist"
    result = extract(
        tmp_path,
        {
            "pkg/__init__.py": "from . import util",
            "pkg/app.py": "from .util import f as run\nfrom ..bad import nope",
            "pkg/util.py": "from pkg import app as other",
            "main.py": f"import pkg.app as x\nopen({str(marker)!r}, 'w')",
            "empty.py": "",
        },
    )
    assert not marker.exists()
    assert result.parsed == 5
    assert ("main.py", "pkg/app.py", 1) in result.edges
    assert ("main.py", "pkg/__init__.py", 1) in result.edges
    assert ("pkg/app.py", "pkg/util.py", 1) in result.edges
    assert ("pkg/util.py", "pkg/app.py", 1) in result.edges
    assert result.gaps == {"pkg/app.py": [(2, "unresolved")]}


def test_js_ts_reexports_require_index_and_cycles(tmp_path):
    result = extract(
        tmp_path,
        {
            "main.tsx": "import type {Thing as T} from './model.js';\nexport * from './views';\nconst a = <div/>;",
            "model.ts": "import lib = require('./api');",
            "api.js": "const m = require('./main');\nimport('./views/index.jsx');",
            "views/index.jsx": "import '../api';",
        },
    )
    assert not result.gaps
    assert set(result.edges) == {
        ("main.tsx", "model.ts", 1),
        ("main.tsx", "views/index.jsx", 2),
        ("model.ts", "api.js", 1),
        ("api.js", "main.tsx", 1),
        ("api.js", "views/index.jsx", 2),
        ("views/index.jsx", "api.js", 1),
    }


def test_gaps_are_explicit_and_redacted(tmp_path):
    result = extract(
        tmp_path,
        {
            "a.ts": "import './both';\nimport(alias);\nimport 'private-name';\nrequire('../../outside')",
            "both.ts": "",
            "both.js": "",
            "oops.ts": "export const = ;",
            "oops.py": "if ?",
            "imports.py": "import unknown\n__import__(var)\nfrom missing import *",
            "binary.js": b"\xff",
            "large.py": b"x" * (analysis.MAX_FILE + 1),
            "other.rs": "",
            "data.py": "",
            "data/__init__.py": "",
            "use.py": "import data",
        },
        True,
    )
    assert not result.edges
    assert result.gaps["a.ts"] == [
        (1, "ambiguous"),
        (2, "dynamic"),
        (3, "unresolved"),
        (4, "unresolved"),
    ]
    assert result.gaps["use.py"] == [(1, "ambiguous")]
    assert result.gaps["imports.py"] == [
        (1, "unresolved"),
        (2, "dynamic"),
        (3, "wildcard"),
    ]
    for path, reason in (
        ("oops.ts", "syntax"),
        ("oops.py", "syntax"),
        ("binary.js", "encoding"),
        ("large.py", "oversized"),
        ("other.rs", "unsupported"),
        ("", "incomplete_snapshot"),
    ):
        assert result.gaps[path][0][1] == reason
    assert "private-name" not in repr(result)


def test_parser_timeout_and_invalid_output(tmp_path, monkeypatch):
    def timeout(*args, **kwargs):
        assert kwargs["env"] == {} and kwargs["cwd"] == "/"
        raise subprocess.TimeoutExpired("unused", 30)

    monkeypatch.setattr(subprocess, "run", timeout)
    with pytest.raises(SyncError, match="parser_failed"):
        extract(tmp_path, {"main.py": "pass"})
    monkeypatch.setattr(analysis, "run_parser", lambda data: [(-1, 1, "import", 0)])
    with pytest.raises(SyncError, match="parser_failed"):
        extract(tmp_path, {"main.py": "pass"})
    monkeypatch.setattr(analysis, "MAX_BATCH", 1)
    with pytest.raises(SyncError, match="resource_limit"):
        extract(tmp_path, {"main.py": "pass"})


@pytest.mark.anyio
@integration
async def test_backfill_current_and_baseline(
    client, queued, remote, fake, monkeypatch, capsys
):
    url, row, key, inbox = queued
    branch = UUID(row["branch_id"])
    submit(row, key, inbox, packet(row))
    reviews.poll()
    assert baseline(row) == UUID(row["id"])
    old_sha = fake.sha
    (remote / "demo.py").write_text("import util\nimport util")
    (remote / "util.py").write_text("import demo")
    (remote / "client.py").write_text("import demo")
    fake.sha = commit(remote)
    job = (await client.post(url + "/sync", json={})).json()
    engine.run(job["id"], "FETCH")
    pair = service.prepare(branch)
    old, new = pair["baseline"], pair["current"]
    assert old.sha == old_sha and new.sha == fake.sha
    assert old.dependents("demo.py") == []
    assert new.dependents("util.py") == ["client.py", "demo.py"]
    assert new.dependents("util.py", transitive=False) == ["demo.py"]
    assert new.graph["demo.py"]["util.py"]["lines"] == {1, 2}
    assert baseline(row) == UUID(row["id"])
    with pytest.raises(SyncError, match="unknown_file"):
        old.dependents("util.py")

    def unexpected(*args):
        pytest.fail("cached graphs must not be parsed again")

    monkeypatch.setattr(service, "analyze", unexpected)
    monkeypatch.setattr("sys.argv", ["graph", str(branch), "--dependents", "util.py"])
    main()
    summary = json.loads(capsys.readouterr().out)
    assert summary["baseline"]["dependents"] is None
    assert summary["current"]["dependents"] == ["client.py", "demo.py"]
    with session() as db:
        cids = [
            UUID(row["commit_id"]),
            db.get(RepositoryBranch, branch).latest_commit_id,
        ]
        for model, count in ((ImportGraph, 2), (CodeRelationship, 4), (SourceFile, 8)):
            records = db.scalars(select(model).where(model.commit_id.in_(cids)))
            assert len(records.all()) == count
    fake.revoked = True
    with pytest.raises(Failure):
        service.prepare(branch)


@pytest.mark.anyio
@integration
async def test_failed_build_never_publishes(queued, monkeypatch):
    _, row, _, _ = queued
    branch = UUID(row["branch_id"])
    cid = UUID(row["commit_id"])

    def change(*args):
        result = analysis.analyze(*args)
        with session() as db, db.begin():
            db.get(RepositoryBranch, branch).monitoring = False
        return result

    monkeypatch.setattr(service, "analyze", change)
    with pytest.raises(SyncError, match="authorization_revoked"):
        service.prepare(branch)
    with session() as db:
        assert (
            db.scalar(select(ImportGraph).where(ImportGraph.commit_id == cid)) is None
        )
        assert db.scalar(select(SourceFile).where(SourceFile.commit_id == cid)) is None
    assert baseline(row) is None


@pytest.mark.anyio
@integration
async def test_reject_tampered_snapshot(queued):
    _, row, _, _ = queued
    storage = Storage(Limits(), UUID(row["repository_id"]))
    path = storage.snapshots / row["coverage_details"]["sha"] / "demo.py"
    path.chmod(0o600)
    path.write_bytes(b"modified")
    path.chmod(0o400)
    with pytest.raises(SyncError, match="snapshot_invalid"):
        service.prepare(UUID(row["branch_id"]))


def test_globs_and_snapshot_mismatch(tmp_path):
    result = extract(tmp_path, {"main.ts": "import.meta.glob('./views/*')"})
    assert result.gaps["main.ts"] == [(1, "unsupported")]
    with pytest.raises(SyncError, match="manifest_mismatch"):
        analysis.analyze(tmp_path, {"main.ts": "0" * 64}, False)


@pytest.mark.anyio
@integration
async def test_graph_before_review_reuses_files_and_cannot_advance_trust(queued):
    _, row, key, inbox = queued
    branch = UUID(row["branch_id"])
    pair = service.prepare(branch)
    assert set(pair) == {"current"}
    assert baseline(row) is None
    submit(row, key, inbox, packet(row))
    reviews.poll()
    assert baseline(row) == UUID(row["id"])
    pair = service.prepare(branch)
    assert pair["current"] is pair["baseline"]


@pytest.mark.anyio
@integration
async def test_head_moves_during_extraction(queued, monkeypatch, fake):
    _, row, _, _ = queued

    def moved(*args):
        fake.sha = "1" * 40
        return analysis.analyze(*args)

    monkeypatch.setattr(service, "analyze", moved)
    with pytest.raises(SyncError, match="stale_branch"):
        service.prepare(UUID(row["branch_id"]))
    with session() as db:
        assert (
            db.scalar(
                select(ImportGraph).where(
                    ImportGraph.commit_id == UUID(row["commit_id"])
                )
            )
            is None
        )
