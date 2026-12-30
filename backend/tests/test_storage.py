import os
import secrets
import subprocess
import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.sync.git import Git, destination, sha
from app.sync.snapshots import cache, reader, safe_path, snapshot
from app.sync.storage import Limits, Storage, SyncError


def git(path, *args):
    return (
        subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=path,
            env={
                "PATH": os.environ["PATH"],
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
        )
        .decode()
        .strip()
    )


def commit(path):
    git(path, "add", "-A")
    git(path, "commit", "-qm", "fixture")
    return git(path, "rev-parse", "HEAD")


@pytest.fixture
def remote(tmp_path, monkeypatch):
    path = tmp_path / "remote"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    (path / "source").write_text("first")
    commit(path)
    start = subprocess.Popen

    def local(args, *a, **kw):
        if "SL_AUTH" in kw.get("env", {}):
            assert "https://github.com/org/repo.git" in args
            args = list(args)
            args[args.index("https://github.com/org/repo.git")] = str(path)
            kw["env"]["GIT_ALLOW_PROTOCOL"] = "file"
            args[1:1] = ["-c", "protocol.file.allow=always"]
        return start(args, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", local)
    return path


@pytest.fixture
def storage(tmp_path):
    return Storage(Limits(root=tmp_path / "private"), uuid4())


def fetch(storage, target=None, branch="main"):
    return cache(storage, 1, "org", "repo", branch, secrets.token_hex(32), target)


def test_git_history(remote, storage):
    g, first, _, _, initial = fetch(storage)
    assert initial and g.available(first)
    before = storage.cache.stat().st_ino
    git(remote, "switch", "-qc", "topic")
    (remote / "file").write_text("new")
    topic = commit(remote)
    assert fetch(storage, branch="topic")[1] == topic
    git(remote, "switch", "-q", "main")
    (remote / "source").rename(remote / "renamed")
    second = commit(remote)
    git(remote, "merge", "-q", "--no-ff", "-m", "merge", "topic")
    g, head, target, _, initial = fetch(storage, first)
    assert not initial and target == first and storage.cache.stat().st_ino == before
    assert g.metadata(head)[1] == [second, topic] and g.ancestor(first, head)
    snapshot(storage, g, first, None)
    snapshot(storage, g, head, None)
    assert (storage.snapshots / first / "source").read_text() == "first"
    assert not (storage.snapshots / head / "source").exists()
    assert (storage.snapshots / head / "renamed").is_file()
    git(remote, "branch", "-D", "topic")
    with pytest.raises(SyncError, match="branch_missing"):
        fetch(storage, branch="topic")
    git(remote, "switch", "--orphan", "replacement")
    (remote / "other").write_text("new history")
    commit(remote)
    git(remote, "branch", "-f", "main", "HEAD")
    g, new, *_ = fetch(storage)
    assert g.available(head) and not g.ancestor(head, new)
    with pytest.raises(SyncError, match="commit_unavailable"):
        fetch(storage, head)


def test_snapshot(remote, storage):
    (remote / "data").mkdir()
    (remote / "data" / "file").write_bytes(b"binary\0")
    (remote / "escape").symlink_to("/etc/passwd")
    (remote / "large").write_bytes(b"x" * 1024)
    (remote / "pointer").write_bytes(b"version https://git-lfs.github.com/spec/v1\n")
    (remote / ".gitattributes").write_text("source filter=unsafe export-ignore")
    git(remote, "add", "-A")
    git(
        remote,
        "update-index",
        "--add",
        "--cacheinfo",
        "160000",
        git(remote, "rev-parse", "HEAD"),
        "sub",
    )
    git(remote, "commit", "-qm", "submodule")
    storage.limits.file_bytes = 100
    g, oid, *_ = fetch(storage)
    info, digest, _ = snapshot(storage, g, oid, None)
    assert info["features"] == {
        "symlinks": 1,
        "submodules": 1,
        "lfs_pointers": 1,
        "oversized": 1,
        "binary": 1,
    }
    assert info["limited"] and info["directories"] == 1
    row = SimpleNamespace(
        repository_id=storage.repo.name,
        sha=oid,
        status="AVAILABLE",
        inventory=info,
        digest=digest,
    )
    assert snapshot(storage, g, oid, row)[2]
    with reader(storage, row) as root:
        assert (
            not (root / "escape").exists() and (root / "source").read_text() == "first"
        )
        storage.limits.lock_wait = 0
        with pytest.raises(SyncError, match="lock_busy"), storage.lease():
            pytest.fail("reader lost its lease")
    (root / "source").chmod(0o600)
    with pytest.raises(SyncError), reader(storage, row):
        pytest.fail("corrupt snapshot")
    assert not snapshot(storage, g, oid, row)[2]


def test_recovery(remote, storage, monkeypatch):
    with pytest.raises(SyncError, match="commit_unavailable"):
        fetch(storage, "0" * 40)
    assert not storage.cache.exists() and not list(storage.temp.iterdir())
    g, oid, *_ = fetch(storage)
    (storage.cache / "identity").write_text("other")
    with pytest.raises(SyncError, match="cache_corrupt"):
        fetch(storage)
    assert not storage.cache.exists()
    g, oid, *_ = fetch(storage)
    storage.limits.snapshot_bytes = 1
    with pytest.raises(SyncError, match="resource_limit"):
        snapshot(storage, g, oid, None)
    assert not list(storage.temp.iterdir()) and not (storage.snapshots / oid).exists()
    g.deadline = time.monotonic() - 1
    with pytest.raises(SyncError, match="git_timeout"):
        g.check()


def test_validation(storage, tmp_path):
    for value in ["../escape", "-c", "https://host", "file:///tmp", "name@host"]:
        with pytest.raises(SyncError):
            destination(value, "repo")
        with pytest.raises(SyncError):
            sha(value)
    for path in (b"/etc/passwd", b"../evil", b".git/config", b"a\\b"):
        with pytest.raises(SyncError):
            safe_path(path, storage.limits)
    with pytest.raises(SyncError):
        Git(storage.repo, storage.limits).ref("--upload-pack=evil")
    storage.cache.symlink_to(tmp_path)
    with pytest.raises(SyncError, match="unsafe_storage"):
        fetch(storage)


def test_auth_environment_and_filters(storage, remote, monkeypatch, tmp_path, caplog):
    marker = tmp_path / "unexpected"
    (remote / ".gitattributes").write_text("source filter=unsafe")
    commit(remote)
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "filter.unsafe.smudge")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", f"touch {marker}")
    token = secrets.token_urlsafe()
    original = subprocess.Popen
    calls = []

    def inspect(args, *pos, **kw):
        assert token not in repr(args)
        assert "GIT_CONFIG_COUNT" not in kw["env"]
        if "SL_AUTH" in kw["env"]:
            assert "fetch" in args
            calls.append(args)
        return original(args, *pos, **kw)

    monkeypatch.setattr(subprocess, "Popen", inspect)
    g, _, oid, *_ = cache(storage, 1, "org", "repo", "main", token, None)
    snapshot(storage, g, oid, None)
    assert len(calls) == 1 and not marker.exists()
    assert token not in caplog.text
    assert b"github.com" not in (storage.cache / "config").read_bytes()
    assert (storage.snapshots / oid / "source").read_text() == "first"


def test_disk_limits_and_baseline(remote, storage):
    from app.sync.engine import ancestry

    storage.limits.cache_bytes = 1
    with pytest.raises(SyncError, match="resource_limit"):
        fetch(storage)
    assert not storage.cache.exists()
    storage.limits.cache_bytes = 1024**2
    g, oid, *_ = fetch(storage)
    assert ancestry(g, "0" * 40, oid) == "UNAVAILABLE"
    assert ancestry(g, None, oid) == "NONE"
    (remote / "two").write_text("extra")
    commit(remote)
    g, new, *_ = fetch(storage)
    storage.limits.files = 1
    with pytest.raises(SyncError, match="resource_limit"):
        snapshot(storage, g, new, None)
