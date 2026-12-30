"""Private POSIX storage. All writers share the same flock-capable filesystem."""

import fcntl
import os
import stat
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from uuid import UUID

from pydantic import Field, PositiveInt
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.config import Settings
from app.infrastructure import store


class Limits(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SYNC_", env_file=Settings.model_config["env_file"], extra="ignore"
    )
    root: Path | None = None
    cache_bytes: PositiveInt = 1024**3
    snapshot_bytes: PositiveInt = 256 * 1024**2
    temp_bytes: PositiveInt = 1024**3
    file_bytes: PositiveInt = 8 * 1024**2
    files: PositiveInt = 20000
    path_bytes: PositiveInt = 512
    git_timeout: PositiveInt = 60
    snapshot_timeout: PositiveInt = 90
    concurrency: PositiveInt = 2
    lock_wait: float = Field(default=2, ge=0, le=10)
    retention_days: PositiveInt = 7
    job_timeout: int = Field(default=300, ge=15, le=3600)


class SyncError(Exception):
    def __init__(self, code, retry=False):
        super().__init__(code)
        self.code = code
        self.retry = retry


def directory(path):
    if path.is_symlink():
        raise SyncError("unsafe_storage")
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise SyncError("unsafe_storage")
    return path


def entries(root, limit):
    stack = [root]
    seen = 0
    while stack:
        parent = stack.pop()
        with os.scandir(parent) as items:
            for item in items:
                seen += 1
                if seen > limit:
                    raise SyncError("resource_limit")
                info = item.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    stack.append(Path(item.path))
                elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise SyncError("unsafe_storage")
                yield Path(item.path), info


def usage(root, maximum):
    total = 0
    for _, info in entries(root, 500000):
        total += info.st_size
        if total > maximum:
            raise SyncError("resource_limit")
    return total


class Storage:
    def __init__(self, limits: Limits, repo_id: UUID):
        self.limits = limits
        root = limits.root
        if (
            not root
            or not root.is_absolute()
            or root.resolve() != root
            or root.is_relative_to(Path(__file__).resolve().parents[3])
        ):
            raise SyncError("storage_unavailable")
        self.root = directory(root)
        self.repo = directory(root / str(UUID(str(repo_id))))
        self.cache = self.repo / "cache"
        self.snapshots = directory(self.repo / "snapshots")
        self.temp = directory(self.repo / "temporary")
        self.guard = lambda: None
        self.lock_fds = ()

    def _lock(self, stack, names, shared=False):
        deadline = time.monotonic() + self.limits.lock_wait
        while True:
            for name in names:
                fd = os.open(
                    self.root / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
                )
                try:
                    fcntl.flock(
                        fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
                    )
                except BlockingIOError:
                    os.close(fd)
                else:
                    stack.callback(os.close, fd)
                    return fd
            if time.monotonic() >= deadline:
                raise SyncError("lock_busy", True)
            time.sleep(0.05)

    @contextmanager
    def lease(self, *, reader=False):
        with ExitStack() as stack:
            repo_fd = self._lock(stack, [self.repo.name + ".lock"], reader)
            if reader:
                yield
                return
            slot_fd = self._lock(
                stack, [f"slot-{i}" for i in range(self.limits.concurrency)]
            )
            lock = store().lock(
                "securelen:sync:" + self.repo.name,
                timeout=self.limits.job_timeout + 30,
                blocking_timeout=self.limits.lock_wait,
            )
            if not lock.acquire():
                raise SyncError("lock_busy", True)

            def guard():
                if not lock.owned():
                    raise SyncError("lock_lost", True)

            self.lock_fds = (repo_fd, slot_fd)
            self.guard = guard
            try:
                yield
            finally:
                self.lock_fds = ()
                if lock.owned():
                    lock.release()
