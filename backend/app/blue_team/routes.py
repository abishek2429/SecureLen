"""Thin owner-scoped HTTP routes for Blue Team vulnerability management."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query

from app.api import DB, Actor
from app.blue_team import contracts as c
from app.blue_team import service
from app.enums import Lifecycle, Severity
from app.infrastructure import allowed
from app.sync.routes import Limit, Offset

ToolName = Literal["semgrep", "gitleaks", "osv-scanner"]
ScannerFilter = Annotated[str | None, Query(pattern=r"^[a-z0-9._-]{1,64}$")]
router = APIRouter(prefix="/blue-team", tags=["Blue Team"])


@router.get("/repositories/{repository_id}/findings", response_model=c.FindingPage)
def list_findings(
    repository_id: UUID,
    user: Actor,
    db: DB,
    branch_id: UUID | None = None,
    status: Lifecycle | None = None,
    severity: Severity | None = None,
    scanner: ScannerFilter = None,
    limit: Limit = 20,
    offset: Offset = 0,
):
    """List owner-scoped findings with deterministic priority and advisory linkage."""
    return service.list_findings(
        db,
        user,
        repository_id,
        branch_id=branch_id,
        status=status,
        severity=severity,
        scanner=scanner,
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{vulnerability_id}", response_model=c.FindingDetail)
def get_finding(vulnerability_id: UUID, user: Actor, db: DB):
    """Fetch a finding with occurrence timeline, remediations and Red Team reviews."""
    return service.get_finding(db, user, vulnerability_id)


@router.post("/findings/{vulnerability_id}/status", response_model=c.FindingDetail)
def update_status(
    vulnerability_id: UUID, data: c.StatusUpdateRequest, user: Actor, db: DB
):
    """Transition finding lifecycle status. RESOLVED requires complete absence proof."""
    if not allowed("blue:" + str(user.id), 30):
        raise HTTPException(429)
    return service.transition_status(db, user, vulnerability_id, data)


@router.post(
    "/findings/{vulnerability_id}/remediations",
    response_model=c.RemediationView,
    status_code=201,
)
def add_remediation(
    vulnerability_id: UUID, data: c.RemediationCreateRequest, user: Actor, db: DB
):
    """Record remediation guidance linked optionally to an exact occurrence."""
    if not allowed("blue:" + str(user.id), 30):
        raise HTTPException(429)
    return service.create_remediation(db, user, vulnerability_id, data)


@router.post(
    "/remediations/{remediation_id}/verify",
    response_model=c.RemediationView,
)
def verify_remediation(
    remediation_id: UUID, data: c.RemediationVerifyRequest, user: Actor, db: DB
):
    """Verify remediation against a complete covering scan on the same branch."""
    if not allowed("blue:" + str(user.id), 30):
        raise HTTPException(429)
    return service.verify_remediation(db, user, remediation_id, data)


@router.get(
    "/repositories/{repository_id}/export/defectdojo",
    response_model=c.DefectDojoExport,
)
def export_defectdojo(
    repository_id: UUID,
    branch_id: UUID,
    tool: ToolName,
    user: Actor,
    db: DB,
):
    """Build an isolated, one-way DefectDojo-compatible JSON export (no egress)."""
    return service.export_defectdojo(
        db, user, repository_id, branch_id=branch_id, tool=tool
    )
