"""Thin owner-scoped reporting and dependency-graph read routes."""

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter
from pydantic import BaseModel

from app.api import DB, Actor
from app.reporting import service

router = APIRouter(prefix="/reports", tags=["Reporting"])


class ScanBucket(BaseModel):
    total: int
    completed: int
    complete_coverage: int
    failed: int
    cancelled: int
    confirmed_units: int
    carried_units: int


class BranchSummary(BaseModel):
    id: UUID
    name: str
    monitoring: bool
    missing: bool
    observed_sha: str | None
    synchronized_sha: str | None
    baseline_scan_id: UUID | None
    stale: bool


class RepoHeader(BaseModel):
    id: UUID
    project_id: UUID
    url: str
    default_branch: str
    status: str
    awaiting_initial_assessment: bool


class Comparison(BaseModel):
    full: ScanBucket
    incremental: ScanBucket


class FindingCounts(BaseModel):
    total: int
    by_status: dict[str, int]
    by_severity: dict[str, int]
    severity_unknown: int


class DynamicSummary(BaseModel):
    imported_reports: int
    sanitized_alerts: int
    live_execution_status: str


class RepositoryReport(BaseModel):
    generated_at: datetime
    repository: RepoHeader
    branches: list[BranchSummary]
    comparison: Comparison
    findings: FindingCounts
    red_team_reviews: dict[str, int]
    remediations: dict[str, int]
    dynamic_assessments: DynamicSummary
    limitations: list[str]


class GraphNode(BaseModel):
    path: str
    language: str | None


class GraphEdge(BaseModel):
    source: str
    target: str
    line: int | None


class DependencyGraphView(BaseModel):
    available: bool
    branch_id: UUID
    branch_name: str
    commit_sha: str | None
    extractor: str
    parsed: int
    gaps: dict
    nodes: list[GraphNode]
    edges: list[GraphEdge]
    truncated: bool
    reason: str | None


@router.get("/repositories/{repository_id}/summary", response_model=RepositoryReport)
def summary(repository_id: UUID, user: Actor, db: DB):
    """Return a tenant-isolated report built strictly from persisted backend records."""
    return service.repository_report(db, user, repository_id)


@router.get(
    "/repositories/{repository_id}/dependencies", response_model=DependencyGraphView
)
def dependencies(
    repository_id: UUID, user: Actor, db: DB, branch_id: UUID | None = None
):
    """Return bounded persisted import graph edges for a repository branch."""
    return service.dependency_graph(db, user, repository_id, branch_id=branch_id)
