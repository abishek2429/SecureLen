"""Only owners can request and inspect reviews. Evidence has no HTTP write path."""

from datetime import datetime, timedelta
from uuid import UUID

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.api import DB, Actor
from app.assessments import receipts, service
from app.enums import Coverage, ScanStatus, ScanType, Severity, Validation
from app.github.schemas import BranchName
from app.infrastructure import allowed
from app.models import Scan
from app.schemas import Input
from app.sync.jobs import history
from app.sync.routes import Limit, Offset

router = APIRouter(tags=["Assessments"])


class RequestReview(Input):
    branch: BranchName | None = None


class Progress(BaseModel):
    state: str
    reason: str | None
    version: str
    requested: int
    confirmed: int
    carried: int = 0
    excluded: int
    observations: int
    review_ms: int
    independent_inventory: bool


class Details(BaseModel):
    sha: str | None = None
    snapshot: str | None = None
    policy: str | None = None
    baseline_scan: UUID | None = None
    ancestry: str | None = None
    changes: int | None = None
    fallback: list[str] = []
    graph: bool = False
    limited: bool | None = None
    limitations: list[str] = []
    tools: dict[str, Progress] = {}


class ScanView(BaseModel):
    id: UUID
    repository_id: UUID
    branch_id: UUID
    commit_id: UUID
    base_commit_id: UUID | None = None
    scan_type: ScanType
    status: ScanStatus
    trigger: str
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    duration: timedelta | None
    failure: str | None
    coverage: Coverage
    coverage_details: Details | None


class Occurrence(BaseModel):
    id: UUID
    vulnerability_id: UUID
    scanner: str
    category: str
    path: str
    severity: Severity | None
    start_line: int | None
    end_line: int | None
    validation: Validation


@router.post(
    "/repositories/{repository_id}/scans", response_model=ScanView, status_code=202
)
def request_full_review(
    repository_id: UUID, user: Actor, db: DB, data: RequestReview | None = None
):
    """Queue signed evidence review for the synchronized monitored head."""
    if not allowed("review:" + str(user.id), 10):
        raise HTTPException(429)
    return service.request(db, user, repository_id, data.branch if data else None)


@router.get("/repositories/{repository_id}/scans", response_model=list[ScanView])
def scan_history(
    repository_id: UUID, user: Actor, db: DB, limit: Limit = 20, offset: Offset = 0
):
    return history(db, user, repository_id, Scan, offset, limit)


@router.get("/scans/{scan_id}", response_model=ScanView)
def scan_progress(scan_id: UUID, user: Actor, db: DB):
    return service.detail(db, user, scan_id)


@router.get("/scans/{scan_id}/findings", response_model=list[Occurrence])
def observations(
    scan_id: UUID, user: Actor, db: DB, limit: Limit = 20, offset: Offset = 0
):
    """List this attempt's observations, including those from incomplete reviews."""
    return service.findings(db, user, scan_id, limit, offset)


@router.get("/scans/{scan_id}/evidence")
def evidence_summary(scan_id: UUID, user: Actor, db: DB) -> receipts.EvidenceSummary:
    """Inspect the completed review receipt and its current branch and policy binding."""
    return receipts.inspect(db, service.detail(db, user, scan_id))
