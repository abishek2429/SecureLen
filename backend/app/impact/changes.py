"""Read exact tree differences from the restricted, leased Git cache."""

import re
from dataclasses import dataclass

from app.enums import Change
from app.sync.snapshots import safe_path
from app.sync.storage import SyncError


@dataclass(frozen=True)
class Delta:
    kind: Change
    previous_path: str | None
    current_path: str | None


def decode(raw, limits):
    if raw and not raw.endswith(b"\0"):
        raise SyncError("invalid_diff")
    fields = iter(raw.split(b"\0")[:-1])
    changes = []
    old, new = set(), set()

    def path():
        return safe_path(next(fields, b""), limits).as_posix()

    for status in fields:
        if len(changes) >= limits.files * 2:
            raise SyncError("resource_limit")
        if status == b"A":
            delta = Delta(Change.ADDED, None, path())
        elif status == b"D":
            delta = Delta(Change.DELETED, path(), None)
        elif status in (b"M", b"T"):
            name = path()
            delta = Delta(Change.MODIFIED, name, name)
        elif re.fullmatch(rb"R(?:0[0-9]{2}|100)", status):
            delta = Delta(Change.RENAMED, path(), path())
            if delta.previous_path == delta.current_path:
                raise SyncError("invalid_diff")
        else:
            raise SyncError("invalid_diff")
        for name, seen in ((delta.previous_path, old), (delta.current_path, new)):
            if name is not None:
                if name in seen:
                    raise SyncError("invalid_diff")
                seen.add(name)
        changes.append(delta)
    return changes
