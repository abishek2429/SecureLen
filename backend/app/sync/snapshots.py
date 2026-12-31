"""Materialize only regular Git blobs. Never invoke checkout, archive or filters."""

import hashlib
import shutil
import stat
import tempfile
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from app.sync.git import Git, sha
from app.sync.storage import SyncError, directory, entries, usage

CONFIG = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"


def quarantine(storage, path):
    storage.guard()
    path.rename(storage.repo / ("quarantine-" + uuid4().hex))


def clear_staging(storage):
    for item in storage.temp.iterdir():
        if item.is_symlink() or not item.is_dir() or not item.name.startswith("stage-"):
            raise SyncError("unsafe_storage")
        shutil.rmtree(item)


def cache_identity(external):
    return f"github:{int(external)}\n".encode()


def checked_cache(storage, external):
    """Validate under a reader or writer lease. Only writers may quarantine."""
    limits = storage.limits
    path = storage.cache
    if path.is_symlink() or not path.is_dir():
        raise SyncError("unsafe_storage")
    marker = cache_identity(external)
    directory(path)
    usage(path, limits.cache_bytes)
    if (
        (path / "identity").stat().st_size != len(marker)
        or (path / "config").stat().st_size != len(CONFIG)
        or (path / "identity").read_bytes() != marker
        or (path / "config").read_bytes() != CONFIG
        or any(
            (path / p).exists()
            for p in (
                "objects/info/alternates",
                "objects/info/http-alternates",
                "shallow",
                "commondir",
                "config.worktree",
                "info/grafts",
            )
        )
    ):
        raise SyncError("cache_corrupt")
    git = Git(path, limits)
    git.check()
    return git


def cache(
    storage,
    external,
    owner,
    name,
    branch,
    token,
    target,
    *,
    baseline=None,
    historical=False,
):
    limits = storage.limits
    path = storage.cache
    if path.is_symlink():
        raise SyncError("unsafe_storage")
    initial = not path.exists()
    if not initial:
        try:
            checked_cache(storage, external)
        except (SyncError, FileNotFoundError) as exc:
            if isinstance(exc, SyncError) and exc.code in (
                "resource_limit",
                "git_timeout",
            ):
                raise
            quarantine(storage, path)
            raise SyncError("cache_corrupt", True) from None
    stage = (
        Path(tempfile.mkdtemp(dir=storage.temp, prefix="stage-")) if initial else path
    )
    try:
        git = Git(stage, limits)
        git.lock_fds = storage.lock_fds
        before = 0 if initial else usage(stage, limits.cache_bytes)
        git.byte_budget = min(limits.cache_bytes, before + limits.temp_bytes)
        if initial:
            git.init()
            (stage / "config").write_bytes(CONFIG)
            (stage / "identity").write_bytes(cache_identity(external))
        try:
            head = git.fetch(owner, name, branch, token)
        except SyncError as exc:
            if not initial and exc.code == "cache_corrupt":
                quarantine(storage, path)
            raise
        oid = sha(target) if target else head
        if baseline:
            git.recover(owner, name, baseline, token)
        if historical:
            git.recover(owner, name, oid, token)
        if not git.available(oid) or (not historical and not git.ancestor(oid, head)):
            raise SyncError("commit_unavailable")
        git.metadata(oid)
        git.pin(oid)
        git.check()
        size = usage(
            stage,
            min(limits.cache_bytes, limits.temp_bytes)
            if initial
            else limits.cache_bytes,
        )
        storage.guard()
        if initial:
            stage.rename(path)
        git.path = path
        return git, head, oid, size, initial
    finally:
        if initial and stage.exists():
            shutil.rmtree(stage)


def safe_path(raw, limits):
    if len(raw) > limits.path_bytes:
        raise SyncError("resource_limit")
    try:
        name = raw.decode("utf8")
    except UnicodeError:
        raise SyncError("unsafe_path") from None
    parts = name.split("/")
    if (
        len(parts) > 64
        or "\\" in name
        or any(
            p.lower() in ("", ".", "..", ".git") or len(p.encode()) > 255 for p in parts
        )
    ):
        raise SyncError("unsafe_path")
    return Path(*parts)


def check_time(deadline):
    if time.monotonic() > deadline:
        raise SyncError("snapshot_timeout")


def fingerprint(root, limits, deadline):
    if root.is_symlink() or not root.is_dir():
        raise SyncError("snapshot_invalid")
    result = hashlib.sha256()
    total = 0
    for file, info in sorted(entries(root, limits.files * 65)):
        check_time(deadline)
        relative = file.relative_to(root).as_posix().encode()
        safe_path(relative, limits)
        result.update(relative + b"\0")
        if stat.S_ISDIR(info.st_mode):
            result.update(b"d")
            continue
        total += info.st_size
        if (
            info.st_size > limits.file_bytes
            or total > limits.snapshot_bytes
            or info.st_mode & 0o377
        ):
            raise SyncError("snapshot_invalid")
        with file.open("rb") as stream:
            result.update(b"f" + hashlib.file_digest(stream, "sha256").digest())
    return result.hexdigest()


def materialize(git, oid, root, temp, deadline):
    limits = git.limits
    git.deadline = deadline
    tree = git.tree(oid)
    selected = []
    counts = Counter()
    extensions = Counter()
    dirs = set()
    total = 0
    if tree.count(b"\0") > limits.files:
        raise SyncError("resource_limit")
    with (
        tempfile.TemporaryFile(dir=temp) as requests,
        tempfile.TemporaryFile(dir=temp) as blobs,
    ):
        for entry in tree.split(b"\0")[:-1]:
            check_time(deadline)
            header, raw = entry.split(b"\t", 1)
            mode, kind, obj, size = header.split()
            path = safe_path(raw, limits)
            if mode not in (b"100644", b"100755") or kind != b"blob":
                counts[
                    {b"120000": "symlinks", b"160000": "submodules"}.get(
                        mode, "unsupported"
                    )
                ] += 1
                continue
            length = int(size)
            if length > limits.file_bytes:
                counts["oversized"] += 1
                continue
            total += length
            if (
                total > limits.snapshot_bytes
                or total * 2 + len(tree) + (len(selected) + 1) * 128 > limits.temp_bytes
            ):
                raise SyncError("resource_limit")
            requests.write(obj + b"\n")
            selected.append((path, obj, length))
        requests.seek(0)
        git.blobs(requests, blobs, limits.temp_bytes - total)
        blobs.seek(0)
        for path, obj, length in selected:
            check_time(deadline)
            if blobs.readline(100) != obj + b" blob " + str(length).encode() + b"\n":
                raise SyncError("snapshot_invalid")
            data = blobs.read(length)
            if len(data) != length or blobs.read(1) != b"\n":
                raise SyncError("snapshot_invalid")
            if data.startswith(b"version https://git-lfs.github.com/spec/v1"):
                counts["lfs_pointers"] += 1
            if b"\0" in data[:8192]:
                counts["binary"] += 1
            extensions[path.suffix.lower()] += 1
            dest = root / path
            for parent in reversed(list(path.parents)[:-1]):
                if parent not in dirs:
                    (root / parent).mkdir(mode=0o700)
                    dirs.add(parent)
            with dest.open("xb") as stream:
                stream.write(data)
            dest.chmod(0o400)
    return {
        "bytes": total,
        "files": len(selected),
        "directories": len(dirs),
        "entries": tree.count(b"\0"),
        "extensions": dict(extensions),
        "features": dict(counts),
        "limited": any(k != "binary" for k in counts),
    }


def snapshot(storage, git, oid, previous):
    end = time.monotonic() + storage.limits.snapshot_timeout
    path = storage.snapshots / sha(oid)
    if path.is_symlink():
        raise SyncError("unsafe_storage")
    if path.exists():
        if previous and previous.status == "AVAILABLE":
            try:
                if fingerprint(path, storage.limits, end) == previous.digest:
                    return previous.inventory, previous.digest, True
            except SyncError as exc:
                if exc.code != "snapshot_invalid":
                    raise
        quarantine(storage, path)
    stage = Path(tempfile.mkdtemp(dir=storage.temp, prefix="stage-"))
    try:
        inventory = materialize(git, oid, stage, storage.temp, end)
        digest = fingerprint(stage, storage.limits, end)
        storage.guard()
        stage.rename(path)
        return inventory, digest, False
    finally:
        if stage.exists():
            shutil.rmtree(stage)


@contextmanager
def reader(storage, row):
    """Consumers must hold this shared lease for the entire read."""
    with storage.lease(reader=True):
        path = storage.snapshots / sha(row.sha)
        if (
            str(row.repository_id) != storage.repo.name
            or row.status != "AVAILABLE"
            or fingerprint(
                path, storage.limits, time.monotonic() + storage.limits.snapshot_timeout
            )
            != row.digest
        ):
            raise SyncError("snapshot_invalid")
        yield path
