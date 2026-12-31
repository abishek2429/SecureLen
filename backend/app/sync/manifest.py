"""Shared immutable file identities for assessment and import graph consumers."""

import hashlib
import stat

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.models import SourceFile
from app.sync.storage import SyncError, entries


def inventory(root, limits):
    hashes = {}
    for path, info in entries(root, limits.files * 65):
        if stat.S_ISREG(info.st_mode):
            with path.open("rb") as stream:
                hashes[path.relative_to(root).as_posix()] = hashlib.file_digest(
                    stream, "sha256"
                ).hexdigest()
    return hashes


def identify(db, commit_id, files):
    if files:
        db.execute(
            insert(SourceFile).on_conflict_do_nothing(
                index_elements=["commit_id", "path"]
            ),
            [
                {"commit_id": commit_id, "path": path, "content_hash": files[path]}
                for path in sorted(files)
            ],
        )
    rows = list(db.scalars(select(SourceFile).where(SourceFile.commit_id == commit_id)))
    if {f.path: f.content_hash for f in rows} != files:
        raise SyncError("manifest_mismatch")
    return {f.path: f.id for f in rows}
