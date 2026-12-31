"""Build a monitored branch's import graphs without modifying assessment state."""

from contextlib import ExitStack
from dataclasses import dataclass
from uuid import UUID

import networkx as nx
from sqlalchemy import insert, select

from app.database import session
from app.github.service import active_connections
from app.graph.analysis import VERSION, analyze
from app.models import (
    CodeRelationship,
    Commit,
    ImportGraph,
    Project,
    Repository,
    RepositoryBranch,
    RepositorySnapshot,
    Scan,
    SourceFile,
    User,
)
from app.sync import engine, manifest, snapshots
from app.sync.storage import Limits, Storage, SyncError


@dataclass(frozen=True)
class View:
    sha: str
    graph: nx.DiGraph
    parsed: int
    gaps: dict

    def dependents(self, path: str, *, transitive=True) -> list[str]:
        if path not in self.graph:
            raise SyncError("unknown_file")
        if transitive:
            return sorted(nx.ancestors(self.graph, path))
        return sorted(self.graph.predecessors(path))


def context(db, branch_id, *, lock=False):
    query = active_connections().where(RepositoryBranch.id == branch_id)
    if lock:
        query = query.with_for_update(of=[Repository, RepositoryBranch, Project, User])
    row = db.execute(query.execution_options(populate_existing=True)).one_or_none()
    if not row:
        raise SyncError("authorization_revoked")
    repo, branch, user = row
    if branch.missing or not branch.latest_commit_id or not repo.installation_id:
        raise SyncError("branch_unavailable")
    if db.get(Commit, branch.latest_commit_id).sha != branch.observed_sha:
        raise SyncError("stale_branch")
    stamp = (
        user.id,
        repo.id,
        repo.installation_id,
        repo.github_identity_id,
        repo.connected_at,
        branch.version,
        branch.baseline_scan_id,
        branch.latest_commit_id,
    )
    return repo, branch, user, stamp


def revisions(db, branch, *, allow_missing_baseline=False):
    refs = {}
    baseline = (
        db.get(Scan, branch.baseline_scan_id) if branch.baseline_scan_id else None
    )
    ids = {"current": branch.latest_commit_id}
    if baseline:
        ids["baseline"] = baseline.commit_id
    for name, cid in ids.items():
        snapshot = db.scalar(
            select(RepositorySnapshot).where(
                RepositorySnapshot.repository_id == branch.repository_id,
                RepositorySnapshot.commit_id == cid,
                RepositorySnapshot.sha == db.get(Commit, cid).sha,
            )
        )
        if snapshot is None or snapshot.status == "INVALID":
            if name == "baseline" and allow_missing_baseline:
                continue
            raise SyncError("snapshot_unavailable")
        if name == "baseline":
            expected = (baseline.coverage_details or {}).get("snapshot")
            if expected and snapshot.digest != expected:
                raise SyncError("baseline_mismatch")
        refs[name] = snapshot
    return refs


def existing(db, snapshot):
    graph = db.scalar(
        select(ImportGraph).where(
            ImportGraph.commit_id == snapshot.commit_id,
            ImportGraph.extractor == VERSION,
        )
    )
    if graph and graph.digest != snapshot.digest:
        raise SyncError("graph_mismatch")
    return graph


def persist(db, snapshot, files, analysis):
    ids = manifest.identify(db, snapshot.commit_id, files)
    record = ImportGraph(
        commit_id=snapshot.commit_id,
        digest=snapshot.digest,
        extractor=VERSION,
        parsed=analysis.parsed,
        gaps=dict(analysis.gaps),
    )
    db.add(record)
    db.flush()
    if analysis.edges:
        db.execute(
            insert(CodeRelationship),
            [
                {
                    "commit_id": snapshot.commit_id,
                    "graph_id": record.id,
                    "kind": "IMPORTS",
                    "source_file_id": ids[src],
                    "target_file_id": ids[dst],
                    "source_line": line,
                }
                for src, dst, line in analysis.edges
            ],
        )
    return record


def load(db, snapshot, record):
    files = dict(
        db.execute(
            select(SourceFile.id, SourceFile.path).where(
                SourceFile.commit_id == snapshot.commit_id
            )
        ).all()
    )
    graph = nx.DiGraph()
    graph.add_nodes_from(files.values())
    for src, dst, line in db.execute(
        select(
            CodeRelationship.source_file_id,
            CodeRelationship.target_file_id,
            CodeRelationship.source_line,
        ).where(
            CodeRelationship.commit_id == snapshot.commit_id,
            CodeRelationship.graph_id == record.id,
        )
    ):
        a, b = files[src], files[dst]
        if not graph.has_edge(a, b):
            graph.add_edge(a, b, lines=set())
        graph[a][b]["lines"].add(line)
    return View(snapshot.sha, nx.freeze(graph), record.parsed, record.gaps)


def prepare(branch_id: UUID) -> dict[str, View]:
    """Trusted operator entry point. Backfill missing revisions in one transaction."""
    with session() as db, ExitStack() as leases:
        repo, branch, user, stamp = context(db, branch_id)
        _, _, head = engine.grant(db, user, repo, branch)
        if head != branch.observed_sha:
            raise SyncError("stale_branch")
        refs = revisions(db, branch)
        unique = {s.commit_id: s for s in refs.values()}
        missing = [s for s in unique.values() if not existing(db, s)]
        db.commit()
        pending = {}
        for snapshot in missing:
            storage = Storage(Limits(), repo.id)
            root = leases.enter_context(snapshots.reader(storage, snapshot))
            files = manifest.inventory(root, storage.limits)
            if len(files) != snapshot.inventory["files"]:
                raise SyncError("manifest_mismatch")
            pending[snapshot.commit_id] = (
                files,
                analyze(root, files, snapshot.inventory["limited"]),
            )
        if missing:
            _, _, head = engine.grant(db, user, repo, branch)
        repo, branch, user, current = context(db, branch_id, lock=True)
        if stamp != current or branch.observed_sha != head:
            raise SyncError("stale_branch")
        for snapshot in unique.values():
            digest = snapshot.digest
            db.refresh(snapshot, with_for_update=True)
            if snapshot.digest != digest or snapshot.status == "INVALID":
                raise SyncError("snapshot_invalid")
        views = {}
        for cid, snapshot in unique.items():
            record = existing(db, snapshot)
            if not record:
                record = persist(db, snapshot, *pending[cid])
            views[cid] = load(db, snapshot, record)
        db.commit()
        return {key: views[s.commit_id] for key, s in refs.items()}
