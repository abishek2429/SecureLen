"""Private synthetic histories and review inventories. No scanner execution."""

import json
from uuid import UUID

import networkx as nx
import pytest
import test_assessments as reports
from sqlalchemy import select
from test_assessments import queued as queued  # noqa: PLC0414
from test_github import integration
from test_storage import commit, fetch, git
from test_storage import storage as storage  # noqa: PLC0414
from test_sync import config as config  # noqa: PLC0414
from test_sync import fake as fake  # noqa: PLC0414
from test_sync import remote as remote  # noqa: PLC0414
from test_sync import setup as setup  # noqa: PLC0414

from app.assessments import service as reviews
from app.config import Settings
from app.database import session
from app.enums import Change
from app.github.provider import Failure
from app.graph import service as graphs
from app.impact import service
from app.impact.__main__ import main
from app.impact.changes import Delta, decode
from app.impact.scope import policy_gaps, select_scopes
from app.models import CodeChange, Scan, Vulnerability
from app.sync import engine
from app.sync.storage import Limits, SyncError


def test_git_diff_paths_and_rewrite(remote, storage):
    (remote / "old").write_text("one\ntwo\nthree\nfour\nfive\n")
    (remote / "gone").write_text("removed")
    first = commit(remote)
    fetch(storage)
    special = "-renamed\twith\nspaces.py"
    (remote / "old").rename(remote / special)
    (remote / special).write_text("one\ntwo\nthree\nfour\nsix\n")
    (remote / "source").write_text("updated")
    (remote / "gone").unlink()
    (remote / "unicodé").write_text("new")
    second = commit(remote)
    fetch(storage)
    with storage.lease(reader=True):
        ancestry, changes = service.compare(storage, 1, first, second)
        assert ancestry == "LINEAR"
        assert set(changes) == {
            Delta(Change.RENAMED, "old", special),
            Delta(Change.MODIFIED, "source", "source"),
            Delta(Change.ADDED, None, "unicodé"),
            Delta(Change.DELETED, "gone", None),
        }
        assert service.compare(storage, 1, first, first) == ("SAME", [])
        assert service.compare(storage, 1, "1" * 40, second) == ("UNAVAILABLE", [])
        with pytest.raises(SyncError, match="cache_corrupt"):
            service.compare(storage, 2, first, second)
    git(remote, "switch", "-qc", "other", first)
    (remote / "source").write_text("alternate")
    alternate = commit(remote)
    fetch(storage, branch="other")
    assert service.compare(storage, 1, second, alternate)[0] == "NON_LINEAR"


@pytest.mark.parametrize(
    "raw",
    [
        b"M\0missing-terminator",
        b"R100\0only-one\0",
        b"A\0../escape\0",
        b"M\0a\0D\0a\0",
        b"X\0a\0",
        b"R100\0a\0a\0",
        b"A\0\xff\0",
    ],
)
def test_bad_diff_fails_closed(raw):
    with pytest.raises(SyncError):
        decode(raw, Limits())


def view(files, edges=(), gaps=None):
    graph = nx.DiGraph()
    graph.add_nodes_from(files)
    graph.add_edges_from(edges)
    return graphs.View("f" * 40, graph, len(files), gaps or {})


def test_both_graphs_forward_context_and_exclusions():
    existing = {f"file{i}.py" for i in range(25)} | {
        "requirements.txt",
        "sub/requirements.txt",
    }
    current = existing | {"new.ts", "added.py"}
    old = view(
        existing | {"old.ts", "gone.py"},
        [
            ("file0.py", "old.ts"),
            ("file1.py", "gone.py"),
            ("file2.py", "file1.py"),
            ("file1.py", "file2.py"),
            ("gone.py", "file3.py"),
        ],
    )
    new = view(
        current,
        [
            ("file4.py", "new.ts"),
            ("file5.py", "added.py"),
            ("file4.py", "file6.py"),
            ("file6.py", "file7.py"),
        ],
    )
    changes = [
        Delta(Change.RENAMED, "old.ts", "new.ts"),
        Delta(Change.DELETED, "gone.py", None),
        Delta(Change.ADDED, None, "added.py"),
    ]
    impact, tools = select_scopes(current, changes, old, new, {"file8.py"}, set())
    assert set(impact) == {f"file{i}.py" for i in range(9)} | {"new.ts", "added.py"}
    assert "baseline_importer" in impact["file2.py"]
    assert "baseline_context" in impact["file3.py"]
    assert "current_context" in impact["file7.py"]
    assert "current_importer" in impact["file5.py"]
    assert impact["file8.py"] == ["prior_observation"]
    assert tools["semgrep"].mode == "TARGETED"
    assert tools["semgrep"].selected == sorted(impact)
    assert tools["gitleaks"].selected == sorted(current)
    assert tools["osv-scanner"].selected == ["requirements.txt", "sub/requirements.txt"]
    for tool in tools.values():
        excluded = set().union(*tool.excluded.values())
        assert not excluded.intersection(tool.selected)
        assert set(tool.selected) | excluded == current
    _, full = select_scopes(current, changes, old, new, set(), {"history_non_linear"})
    assert full["semgrep"].mode == "FULL"
    assert set(tools["semgrep"].selected) < set(full["semgrep"].selected)


@pytest.mark.parametrize(
    ("path", "reason"),
    [
        ("auth.py", "shared_configuration_or_access_control"),
        ("config/runtime.ts", "shared_configuration_or_access_control"),
        ("requirements.txt", "non_source_or_manifest_change"),
        ("package.json", "non_source_or_manifest_change"),
    ],
)
def test_shared_changes_expand(path, reason):
    files = {"a.py", "b.py", "c.py", path}
    graph = view(files)
    _, tools = select_scopes(
        files, [Delta(Change.MODIFIED, path, path)], graph, graph, set(), set()
    )
    assert reason in tools["semgrep"].reasons
    assert tools["semgrep"].mode == "FULL"


def test_uncertainty_and_incompatible_policy():
    files = {"a.py", "b.py", "c.py"}
    old = view(files, gaps={"b.py": [[2, "dynamic"]]})
    _, tools = select_scopes(
        files, [Delta(Change.MODIFIED, "a.py", "a.py")], old, None, set(), set()
    )
    assert tools["semgrep"].reasons == ["baseline_dynamic", "current_graph_missing"]
    assert tools["semgrep"].selected == sorted(files)
    assert tools["osv-scanner"].mode == "UNAVAILABLE"
    gaps = policy_gaps(
        {"policy": "unknown", "tools": {}},
        Settings(_env_file=None, assessment_policy_digest=""),
    )
    assert {
        "policy_unverified",
        "file_local_rules_unconfirmed",
        "incompatible_semgrep",
    } <= gaps


@pytest.fixture
def modules(remote, monkeypatch):
    (remote / "source").rename(remote / "core.py")
    inputs = {f"other{i}.py": b"pass\n" for i in range(14)}
    inputs.update(
        {
            "demo.py": b"pass\n",
            "core.py": b"import shared\n",
            "shared.py": b"x=1\n",
            "consumer.py": b"import core\n",
            "retire.py": b"y=2\n",
            "move.py": b"z=3\n",
            "requirements.txt": b"example==1.0\n",
        }
    )
    monkeypatch.setattr(reports, "DATA", inputs)
    monkeypatch.setenv("ASSESSMENT_FILE_LOCAL_POLICY_DIGEST", "a" * 64)


def publish(queued):
    _, row, key, inbox = queued
    packet = reports.packet(row)
    report = packet["reports"]["semgrep"]
    data = json.loads(report["body"])
    data["paths"]["scanned"] = sorted(p for p in reports.DATA if p.endswith(".py"))
    report["body"] = json.dumps(data)
    reports.submit(row, key, inbox, packet)
    reviews.poll()
    assert reports.baseline(row) == UUID(row["id"])


async def sync(client, url):
    job = (await client.post(url + "/sync", json={})).json()
    engine.run(job["id"], "FETCH")


@pytest.mark.anyio
@integration
async def test_exact_branch_pair_replay_and_preservation(
    modules, queued, client, remote, fake, monkeypatch, capsys
):
    url, row, _, _ = queued
    branch = UUID(row["branch_id"])
    base = fake.sha
    publish(queued)
    (remote / "core.py").write_text("import shared\nx=2\n")
    (remote / "move.py").rename(remote / "moved.py")
    fake.sha = commit(remote)
    await sync(client, url)
    (remote / "retire.py").unlink()
    (remote / "added.py").write_text("a=42\n")
    fake.sha = commit(remote)
    await sync(client, url)
    initial = service.review(branch)
    assert "baseline_graph_missing" in initial["review"]["semgrep"].reasons
    graphs.prepare(branch)
    report = service.review(branch)
    assert report["base"] == base and report["target"] == fake.sha
    assert {c.kind for c in report["changes"]} == set(Change)
    scope = report["review"]["semgrep"]
    assert scope.mode == "TARGETED", scope
    assert scope.selected == [
        "added.py",
        "consumer.py",
        "core.py",
        "demo.py",
        "moved.py",
        "shared.py",
    ]
    assert report["impact"]["demo.py"] == ["prior_observation"]
    monkeypatch.setattr("sys.argv", ["impact", str(branch)])
    main()
    assert (
        json.loads(capsys.readouterr().out)["review"]["semgrep"]["selected"]
        == scope.selected
    )
    monkeypatch.setenv("ASSESSMENT_POLICY_DIGEST", "b" * 64)
    assert "policy_unverified" in service.review(branch)["review"]["semgrep"].reasons
    with session() as db:
        deltas = db.scalars(
            select(CodeChange).where(
                CodeChange.repository_id == UUID(row["repository_id"])
            )
        ).all()
        assert len(deltas) == 4
        assert all(c.base_commit_id == UUID(row["commit_id"]) for c in deltas)
        assert len(db.scalars(select(Scan).where(Scan.branch_id == branch)).all()) == 1
        assert (
            db.scalar(
                select(Vulnerability).where(Vulnerability.branch_id == branch)
            ).status
            == "OPEN"
        )
    assert reports.baseline(row) == UUID(row["id"])
    fake.revoked = True
    with pytest.raises(Failure):
        service.review(branch)


@pytest.mark.anyio
@integration
async def test_no_baseline_and_stale_head(queued, client, remote, fake, monkeypatch):
    url, row, _, _ = queued
    branch = UUID(row["branch_id"])
    initial = service.review(branch)
    assert initial["base"] is None
    assert "history_none" in initial["review"]["semgrep"].reasons
    assert reports.baseline(row) is None
    publish(queued)
    (remote / "demo.py").write_text("v=1")
    fake.sha = commit(remote)
    await sync(client, url)
    compare = service.compare

    def move_head(*args):
        result = compare(*args)
        fake.sha = "1" * 40
        return result

    monkeypatch.setattr(service, "compare", move_head)
    with pytest.raises(SyncError, match="stale_branch"):
        service.review(branch)
    assert reports.baseline(row) == UUID(row["id"])
    with session() as db:
        assert (
            db.scalar(
                select(CodeChange).where(
                    CodeChange.repository_id == UUID(row["repository_id"])
                )
            )
            is None
        )


def test_inventory_mismatch_and_impact_threshold():
    files = {"main.py", "lib.py", "side.py", "extra.py"}
    old = view(files | {"absent.py"})
    new = view(files, [("main.py", "lib.py")])
    _, scopes = select_scopes(
        files, [Delta(Change.MODIFIED, "lib.py", "lib.py")], old, new, set(), set()
    )
    assert scopes["semgrep"].reasons == ["diff_inventory_mismatch", "widespread_impact"]
    assert scopes["semgrep"].selected == sorted(files)


@pytest.mark.anyio
@integration
async def test_rewritten_history_and_replayed_rows(
    modules, queued, client, remote, fake, monkeypatch
):
    url, row, _, _ = queued
    branch = UUID(row["branch_id"])
    publish(queued)
    git(remote, "switch", "-qc", "alternate", "HEAD^")
    (remote / "alt.py").write_text("pass")
    fake.sha = commit(remote)
    git(remote, "branch", "-f", "main", fake.sha)
    await sync(client, url)
    graphs.prepare(branch)
    monkeypatch.setenv("ASSESSMENT_POLICY_DIGEST", "invalid-value-must-stay-private")
    result = service.review(branch)
    assert result["ancestry"] == "NON_LINEAR"
    assert result["policy"] is None
    assert "history_non_linear" in result["review"]["semgrep"].reasons
    assert reports.baseline(row) == UUID(row["id"])
    with session() as db, db.begin():
        change = db.scalar(
            select(CodeChange).where(
                CodeChange.repository_id == UUID(row["repository_id"])
            )
        )
        change.current_path = "different.py"
        change.previous_path = "different.py"
        change.kind = Change.MODIFIED
    with pytest.raises(SyncError, match="diff_mismatch"):
        service.review(branch)
    assert reports.baseline(row) == UUID(row["id"])
