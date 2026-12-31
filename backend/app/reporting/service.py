"""Tenant-isolated report summaries and persisted dependency-graph reads."""

from datetime import UTC, datetime
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, select

from app.enums import Coverage, Lifecycle, ScanStatus, ScanType, Severity, Verification
from app.graph.analysis import VERSION as GRAPH_VERSION
from app.models import (
    CodeRelationship,
    Commit,
    DynamicAssessment,
    ImportGraph,
    RedTeamReview,
    Remediation,
    Repository,
    RepositoryBranch,
    Scan,
    SourceFile,
    User,
    Vulnerability,
)
from app.projects import MissingProject, owned

MAX_GRAPH_NODES = 200
MAX_GRAPH_EDGES = 500
MAX_REPORT_SCANS = 500


def _owned_repo(db, user: User, repository_id: UUID) -> Repository:
    repo = db.scalar(owned(user, Repository).where(Repository.id == repository_id))
    if repo is None:
        raise MissingProject
    return repo


def _scan_bucket(db, repository_id: UUID, scan_type: ScanType) -> dict:
    base = (Scan.repository_id == repository_id, Scan.scan_type == scan_type)
    total = db.scalar(select(func.count()).select_from(Scan).where(*base)) or 0
    completed = (
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(*base, Scan.status == ScanStatus.COMPLETED)
        )
        or 0
    )
    complete = (
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(
                *base,
                Scan.status == ScanStatus.COMPLETED,
                Scan.coverage == Coverage.COMPLETE,
            )
        )
        or 0
    )
    failed = (
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(*base, Scan.status == ScanStatus.FAILED)
        )
        or 0
    )
    cancelled = (
        db.scalar(
            select(func.count())
            .select_from(Scan)
            .where(*base, Scan.status == ScanStatus.CANCELLED)
        )
        or 0
    )
    rows = db.scalars(
        select(Scan.coverage_details)
        .where(*base)
        .order_by(Scan.created_at.desc(), Scan.id)
        .limit(MAX_REPORT_SCANS)
    ).all()
    carried = 0
    confirmed = 0
    for details in rows:
        tools = (details or {}).get("tools") or {}
        if isinstance(tools, dict):
            for entry in tools.values():
                if isinstance(entry, dict):
                    carried += int(entry.get("carried") or 0)
                    confirmed += int(entry.get("confirmed") or 0)
    return {
        "total": int(total),
        "completed": int(completed),
        "complete_coverage": int(complete),
        "failed": int(failed),
        "cancelled": int(cancelled),
        "confirmed_units": confirmed,
        "carried_units": carried,
    }


def repository_report(db, user: User, repository_id: UUID) -> dict:
    """Aggregate persisted repository state with zero invented metrics."""
    repo = _owned_repo(db, user, repository_id)
    branches = db.scalars(
        select(RepositoryBranch)
        .where(RepositoryBranch.repository_id == repo.id)
        .order_by(RepositoryBranch.name)
    ).all()
    branch_views = []
    for b in branches:
        sync_sha = (
            db.scalar(select(Commit.sha).where(Commit.id == b.latest_commit_id))
            if b.latest_commit_id
            else None
        )
        branch_views.append(
            {
                "id": b.id,
                "name": b.name,
                "monitoring": b.monitoring,
                "missing": b.missing,
                "observed_sha": b.observed_sha,
                "synchronized_sha": sync_sha,
                "baseline_scan_id": b.baseline_scan_id,
                "stale": bool(
                    b.observed_sha and sync_sha and b.observed_sha != sync_sha
                ),
            }
        )

    status_counts = {s.value: 0 for s in Lifecycle}
    for st, count in db.execute(
        select(Vulnerability.status, func.count())
        .where(Vulnerability.repository_id == repo.id)
        .group_by(Vulnerability.status)
    ):
        status_counts[st.value if hasattr(st, "value") else st] = int(count)

    severity_counts = {s.value: 0 for s in Severity}
    severity_unknown = 0
    for sev, count in db.execute(
        select(Vulnerability.severity, func.count())
        .where(Vulnerability.repository_id == repo.id)
        .group_by(Vulnerability.severity)
    ):
        if sev is None:
            severity_unknown = int(count)
        else:
            severity_counts[sev.value if hasattr(sev, "value") else sev] = int(count)

    red_counts = dict(
        db.execute(
            select(RedTeamReview.status, func.count())
            .where(RedTeamReview.repository_id == repo.id)
            .group_by(RedTeamReview.status)
        ).all()
    )

    rem_counts = {v.value: 0 for v in Verification}
    for ver, count in db.execute(
        select(Remediation.verification, func.count())
        .join(Vulnerability, Vulnerability.id == Remediation.vulnerability_id)
        .where(Vulnerability.repository_id == repo.id)
        .group_by(Remediation.verification)
    ):
        rem_counts[ver.value if hasattr(ver, "value") else ver] = int(count)

    dyn_count = (
        db.scalar(
            select(func.count())
            .select_from(DynamicAssessment)
            .where(DynamicAssessment.repository_id == repo.id)
        )
        or 0
    )
    dyn_alerts = (
        db.scalar(
            select(func.coalesce(func.sum(DynamicAssessment.alert_count), 0)).where(
                DynamicAssessment.repository_id == repo.id
            )
        )
        or 0
    )

    full_bucket = _scan_bucket(db, repo.id, ScanType.FULL)
    inc_bucket = _scan_bucket(db, repo.id, ScanType.INCREMENTAL)
    limitations = [
        "Counts reflect persisted backend records only; no benchmark speedup or recall claim is made.",
        "Live dynamic ZAP/Juice Shop execution is deferred; dynamic counts reflect authorized lab report imports only.",
    ]
    if full_bucket["total"] == 0 and inc_bucket["total"] == 0:
        limitations.append(
            "No assessment scans have been recorded for this repository."
        )
    if severity_unknown > 0:
        limitations.append(
            f"{severity_unknown} finding(s) have unreported severity and are tracked separately."
        )
    if (
        full_bucket["total"] > MAX_REPORT_SCANS
        or inc_bucket["total"] > MAX_REPORT_SCANS
    ):
        limitations.append(
            f"Tool unit totals reflect the newest {MAX_REPORT_SCANS} scans per type."
        )

    return {
        "generated_at": datetime.now(UTC),
        "repository": {
            "id": repo.id,
            "project_id": repo.project_id,
            "url": repo.url,
            "default_branch": repo.default_branch,
            "status": repo.status.value
            if hasattr(repo.status, "value")
            else repo.status,
            "awaiting_initial_assessment": repo.awaiting_initial_assessment,
        },
        "branches": branch_views,
        "comparison": {
            "full": full_bucket,
            "incremental": inc_bucket,
        },
        "findings": {
            "total": sum(status_counts.values()),
            "by_status": status_counts,
            "by_severity": severity_counts,
            "severity_unknown": severity_unknown,
        },
        "red_team_reviews": {str(k): int(v) for k, v in red_counts.items()},
        "remediations": rem_counts,
        "dynamic_assessments": {
            "imported_reports": int(dyn_count),
            "sanitized_alerts": int(dyn_alerts),
            "live_execution_status": "deferred",
        },
        "limitations": limitations,
    }


def dependency_graph(
    db, user: User, repository_id: UUID, *, branch_id: UUID | None = None
) -> dict:
    """Return bounded persisted import graph nodes and edges for a synchronized branch."""
    repo = _owned_repo(db, user, repository_id)
    branch = (
        db.scalar(
            select(RepositoryBranch).where(
                RepositoryBranch.id == branch_id,
                RepositoryBranch.repository_id == repo.id,
            )
        )
        if branch_id is not None
        else db.scalar(
            select(RepositoryBranch).where(
                RepositoryBranch.repository_id == repo.id,
                RepositoryBranch.name == repo.default_branch,
            )
        )
    )
    if branch is None:
        raise HTTPException(404)
    if branch.latest_commit_id is None:
        return {
            "available": False,
            "branch_id": branch.id,
            "branch_name": branch.name,
            "commit_sha": None,
            "extractor": GRAPH_VERSION,
            "parsed": 0,
            "gaps": {},
            "nodes": [],
            "edges": [],
            "truncated": False,
            "reason": "no_synchronized_commit",
        }
    commit_sha = db.scalar(
        select(Commit.sha).where(Commit.id == branch.latest_commit_id)
    )
    record = db.scalar(
        select(ImportGraph).where(
            ImportGraph.commit_id == branch.latest_commit_id,
            ImportGraph.extractor == GRAPH_VERSION,
        )
    )
    if record is None:
        return {
            "available": False,
            "branch_id": branch.id,
            "branch_name": branch.name,
            "commit_sha": commit_sha,
            "extractor": GRAPH_VERSION,
            "parsed": 0,
            "gaps": {},
            "nodes": [],
            "edges": [],
            "truncated": False,
            "reason": "import_graph_not_prepared",
        }
    files = db.execute(
        select(SourceFile.id, SourceFile.path, SourceFile.language)
        .where(SourceFile.commit_id == branch.latest_commit_id)
        .order_by(SourceFile.path)
        .limit(MAX_GRAPH_NODES + 1)
    ).all()
    node_truncated = len(files) > MAX_GRAPH_NODES
    files = files[:MAX_GRAPH_NODES]
    path_by_id = {fid: path for fid, path, _ in files}
    node_list = [{"path": path, "language": lang} for _, path, lang in files]
    edge_rows = db.execute(
        select(
            CodeRelationship.source_file_id,
            CodeRelationship.target_file_id,
            CodeRelationship.source_line,
        )
        .where(
            CodeRelationship.commit_id == branch.latest_commit_id,
            CodeRelationship.graph_id == record.id,
        )
        .order_by(
            CodeRelationship.source_file_id,
            CodeRelationship.target_file_id,
            CodeRelationship.source_line,
        )
        .limit(MAX_GRAPH_EDGES + 1)
    ).all()
    edge_truncated = len(edge_rows) > MAX_GRAPH_EDGES
    edges = []
    for src_id, dst_id, line in edge_rows[:MAX_GRAPH_EDGES]:
        src_path = path_by_id.get(src_id)
        dst_path = path_by_id.get(dst_id)
        if src_path and dst_path:
            edges.append({"source": src_path, "target": dst_path, "line": line})

    return {
        "available": True,
        "branch_id": branch.id,
        "branch_name": branch.name,
        "commit_sha": commit_sha,
        "extractor": record.extractor,
        "parsed": record.parsed,
        "gaps": dict(record.gaps or {}),
        "nodes": node_list,
        "edges": edges,
        "truncated": node_truncated or edge_truncated,
        "reason": None,
    }
