"""Restricted Git plumbing. No checkout, repository hooks or working tree."""

import base64
import contextlib
import os
import re
import selectors
import signal
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

from app.sync.storage import SyncError, usage


def sha(value):
    if not re.fullmatch(r"[0-9a-f]{40}", value):
        raise SyncError("invalid_commit")
    return value


def destination(owner, name):
    if (
        owner.startswith("-")
        or not re.fullmatch(r"[A-Za-z0-9-]+", owner)
        or not re.fullmatch(r"[A-Za-z0-9_.-]+", name)
        or name in (".", "..")
    ):
        raise SyncError("unsafe_destination")
    return f"https://github.com/{owner}/{name}.git"


class Git:
    def __init__(self, path: Path, limits):
        self.path = path
        self.limits = limits
        self.deadline = None
        self.lock_fds = ()
        self.byte_budget = limits.cache_bytes

    def _run(
        self, *args, token=None, limit=1024 * 1024, ok=(0,), sink=None, source=None
    ):
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": "/nonexistent",
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "https",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_ATTR_NOSYSTEM": "1",
            "GIT_CEILING_DIRECTORIES": str(self.path.parent),
        }
        cmd = [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "credential.helper=",
            "-c",
            "http.followRedirects=false",
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
        ]
        if token:
            env["SL_AUTH"] = (
                "Authorization: Basic "
                + base64.b64encode(("x-access-token:" + token).encode()).decode()
            )
            cmd.append("--config-env=http.extraHeader=SL_AUTH")
        deadline = time.monotonic() + self.limits.git_timeout
        if self.deadline:
            deadline = min(deadline, self.deadline)
        result = bytearray()
        errors = bytearray()
        count = 0
        proc = subprocess.Popen(
            [*cmd, *args],
            env=env,
            cwd=self.path,
            stdin=source if source else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            pass_fds=self.lock_fds,
        )
        try:
            with selectors.DefaultSelector() as selector:
                for stream in (proc.stdout, proc.stderr):
                    selector.register(stream, selectors.EVENT_READ)
                next_check = time.monotonic() + 0.5
                while selector.get_map():
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise SyncError("git_timeout", True)
                    if token and time.monotonic() >= next_check:
                        # Packfiles can be renamed between scandir and stat.
                        with contextlib.suppress(FileNotFoundError):
                            usage(self.path, self.byte_budget)
                        next_check = time.monotonic() + 0.5
                    for key, _ in selector.select(min(left, 0.5) if token else left):
                        data = os.read(key.fd, 65536)
                        if not data:
                            selector.unregister(key.fd)
                        elif key.fileobj is proc.stderr:
                            errors.extend(data[: 8192 - len(errors)])
                        else:
                            count += len(data)
                            if count > limit:
                                raise SyncError("resource_limit")
                            if sink is not None:
                                sink.write(data)
                            else:
                                result.extend(data)
            rc = proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise SyncError("git_timeout", True) from None
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        if rc not in ok:
            if b"No space left" in errors:
                raise SyncError("disk_full")
            if token:
                if any(
                    word in errors.lower()
                    for word in (b"authentication", b"401", b"403")
                ):
                    raise SyncError("git_authentication", True)
                if b"couldn't find remote ref" in errors:
                    raise SyncError("branch_missing")
                if b"not our ref" in errors or b"unadvertised object" in errors:
                    raise SyncError("commit_unavailable")
                if b"cannot lock ref" in errors:
                    raise SyncError("cache_corrupt", True)
                raise SyncError("git_network", True)
            raise SyncError("git_failed")
        return bytes(result), rc

    def init(self):
        self._run("init", "--bare", "--template=", "--initial-branch=main", ".")

    def check(self):
        if self._run("rev-parse", "--is-bare-repository")[0] != b"true\n":
            raise SyncError("cache_corrupt")
        self._run("fsck", "--full", "--no-dangling", "--no-progress")

    def ref(self, branch):
        if (
            not branch
            or branch.startswith("-")
            or len(branch.encode()) > 255
            or "\0" in branch
        ):
            raise SyncError("invalid_branch")
        ref = "refs/heads/" + branch
        if self._run("check-ref-format", ref, ok=(0, 1))[1]:
            raise SyncError("invalid_branch")
        return ref

    def fetch(self, owner, name, branch, token):
        ref = self.ref(branch)
        self._run(
            "fetch",
            "--atomic",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            "--",
            destination(owner, name),
            "+" + ref + ":refs/securelen/" + branch,
            token=token,
        )
        return sha(
            self._run(
                "rev-parse",
                "--verify",
                "--end-of-options",
                "refs/securelen/" + branch + "^{commit}",
            )[0]
            .decode()
            .strip()
        )

    def recover(self, owner, name, oid, token):
        """Only DB-confirmed historical objects may be requested by SHA."""
        if self.available(oid):
            return
        try:
            self._run(
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-write-fetch-head",
                "--no-auto-maintenance",
                "--",
                destination(owner, name),
                sha(oid),
                token=token,
            )
        except SyncError as exc:
            if exc.code not in ("commit_unavailable", "branch_missing"):
                raise
            return
        if self.available(oid):
            self.pin(oid)

    def available(self, oid):
        value, rc = self._run("cat-file", "-t", sha(oid), ok=(0, 128))
        return not rc and value == b"commit\n"

    def ancestor(self, old, new):
        return (
            self._run("merge-base", "--is-ancestor", sha(old), sha(new), ok=(0, 1))[1]
            == 0
        )

    def pin(self, oid):
        self._run("update-ref", "refs/history/" + sha(oid), oid)

    def metadata(self, oid):
        raw = self._run(
            "show",
            "-s",
            "--no-show-signature",
            "--format=%P%x00%at%x00%ct%x00%an%x00%cn%x00%B",
            sha(oid),
            "--",
        )[0]
        parents, authored, committed, author, committer, message = raw.decode(
            "utf8", "replace"
        ).split("\0", 5)
        parent_ids = [sha(v) for v in parents.split()]
        if len(parent_ids) > 64:
            raise SyncError("resource_limit")
        return {
            "sha": oid,
            "author": author[:200],
            "committer": committer[:200],
            "message": message.replace("\0", "")[:4096],
            "subject": message.partition("\n")[0].replace("\0", "")[:256],
            "authored_at": datetime.fromtimestamp(int(authored), UTC),
            "committed_at": datetime.fromtimestamp(int(committed), UTC),
        }, parent_ids

    def diff_status(self, base, target):
        """Machine-readable paths only. Bound Git's inexact rename search."""
        return self._run(
            "diff",
            "--name-status",
            "-z",
            "--no-ext-diff",
            "--no-textconv",
            "--find-renames=50%",
            "-l200",
            "--ignore-submodules=none",
            sha(base),
            sha(target),
            "--",
            limit=min(32 * 1024**2, self.limits.temp_bytes),
        )[0]

    def tree(self, oid):
        return self._run(
            "ls-tree",
            "-rlz",
            sha(oid),
            "--",
            limit=min(32 * 1024**2, self.limits.temp_bytes),
        )[0]

    def blobs(self, source, sink, limit):
        self._run("cat-file", "--batch", source=source, sink=sink, limit=limit)
