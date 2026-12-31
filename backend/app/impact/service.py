"""Operator-only comparison of the trusted branch baseline and synchronized head."""

from uuid import UUID

from sqlalchemy import insert, select

from app.assessments import evidence
from app.config import Settings
from app.database import session
from app.graph import service as graphs
from app.graph.analysis import MAX_FILES, language
from app.impact.changes import Delta, decode
from app.impact.scope import policy_gaps, select_scopes
from app.models import (
    CodeChange,
    Commit,
    Scan,
    SourceFile,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.scanners.contracts import SEMGREP
from app.sync import engine, manifest, snapshots
from app.sync.storage import Limits, Storage, SyncError


def prior_paths(db, branch_id):
    occurrence = VulnerabilityOccurrence
    rows = db.scalars(
        select(SourceFile.path)
        .join_from(SourceFile, occurrence, SourceFile.id == occurrence.file_id)
        .join(Vulnerability, Vulnerability.id == occurrence.vulnerability_id)
        .where(
            Vulnerability.branch_id == branch_id,
            Vulnerability.status.not_in(("RESOLVED", "FALSE_POSITIVE")),
            occurrence.scan_id == Vulnerability.last_scan_id,
        )
        .distinct()
        .limit(MAX_FILES + 1)
    )
    paths = set(rows)
    if len(paths) > MAX_FILES:
        raise SyncError("resource_limit")
    return paths


def persist(db, snapshot, base_id, changes):
    """Caller holds the repository lock. A commit pair is shared across branches."""
    existing = db.execute(
        select(
            CodeChange.kind, CodeChange.previous_path, CodeChange.current_path
        ).where(
            CodeChange.base_commit_id == base_id,
            CodeChange.commit_id == snapshot.commit_id,
        )
    ).all()
    if existing:
        if len(existing) != len(changes) or {Delta(*row) for row in existing} != set(
            changes
        ):
            raise SyncError("diff_mismatch")
    elif changes:
        db.execute(
            insert(CodeChange),
            [
                {
                    "repository_id": snapshot.repository_id,
                    "commit_id": snapshot.commit_id,
                    "base_commit_id": base_id,
                    "kind": change.kind,
                    "previous_path": change.previous_path,
                    "current_path": change.current_path,
                }
                for change in changes
            ],
        )


def compare(storage, external, base, target):
    if not base:
        return "NONE", []
    if base == target:
        return "SAME", []
    if not storage.cache.exists():
        return "UNAVAILABLE", []
    git = snapshots.checked_cache(storage, external)
    if not git.available(target):
        raise SyncError("commit_unavailable")
    ancestry = engine.ancestry(git, base, target)
    if ancestry == "UNAVAILABLE":
        return ancestry, []
    return ancestry, decode(git.diff_status(base, target), storage.limits)


def review(branch_id: UUID):
    """Generate review metadata only. No scan, finding or branch mutations."""
    cfg = Settings()
    with session() as db:
        repo, branch, user, stamp = graphs.context(db, branch_id)
        _, _, head = engine.grant(db, user, repo, branch)
        if head != branch.observed_sha:
            raise SyncError("stale_branch")
        refs = graphs.revisions(db, branch, allow_missing_baseline=True)
        target = refs["current"]
        scan = (
            db.get(Scan, branch.baseline_scan_id) if branch.baseline_scan_id else None
        )
        base = db.get(Commit, scan.commit_id).sha if scan else None
        views = {}
        for key, snapshot in refs.items():
            record = graphs.existing(db, snapshot)
            if record:
                views[key] = graphs.load(db, snapshot, record)
        prior = prior_paths(db, branch_id)
        db.commit()
        storage = Storage(Limits(), repo.id)
        with snapshots.reader(storage, target) as root:
            files = set(manifest.inventory(root, storage.limits))
            ancestry, changes = compare(storage, repo.github_repository_id, base, head)
            limitations = evidence.limitations(target.inventory, files)
            if any(language(path) for path in files - evidence.scope(SEMGREP, files)):
                limitations.append("unsupported_source_type")
            reasons = set(limitations)
            if ancestry != "LINEAR":
                reasons.add("history_" + ancestry.lower())
            if scan:
                reasons.update(policy_gaps(scan.coverage_details, cfg))
            impact, scopes = select_scopes(
                files,
                changes,
                views.get("baseline"),
                views.get("current"),
                prior,
                reasons,
            )
            _, _, verified = engine.grant(db, user, repo, branch)
            _, _, _, current = graphs.context(db, branch_id, lock=True)
            if current != stamp or verified != head:
                raise SyncError("stale_branch")
            digest = target.digest
            db.refresh(target, with_for_update=True)
            if target.digest != digest or target.status != "AVAILABLE":
                raise SyncError("snapshot_invalid")
            if scan and ancestry in {"LINEAR", "NON_LINEAR"}:
                persist(db, target, scan.commit_id, changes)
            db.commit()
            return {
                "branch": str(branch_id),
                "branch_version": branch.version,
                "baseline_scan": str(scan.id) if scan else None,
                "base": base,
                "target": head,
                "snapshot": digest,
                "ancestry": ancestry,
                "policy": cfg.assessment_policy_digest
                if evidence.configured(cfg)
                else None,
                "extractor": graphs.VERSION,
                "graphs": sorted(views),
                "changes": changes,
                "impact": impact,
                "limitations": limitations,
                "review": scopes,
            }
