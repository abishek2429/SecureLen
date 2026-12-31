"""Thin owner-scoped HTTP routes for authorized dynamic lab report imports."""

from uuid import UUID

from fastapi import APIRouter, HTTPException

from app.api import DB, Actor
from app.dynamic import contracts as c
from app.dynamic import service
from app.infrastructure import allowed
from app.sync.routes import Limit, Offset

router = APIRouter(prefix="/dynamic", tags=["Dynamic Assessment"])


@router.post(
    "/repositories/{repository_id}/imports",
    response_model=c.DynamicAssessmentView,
    status_code=201,
)
def import_report(
    repository_id: UUID, data: c.ImportLabReportRequest, user: Actor, db: DB
):
    """Import a sanitized, origin-contained ZAP lab report. Never executes scans."""
    if not allowed("dynamic:" + str(user.id), 10):
        raise HTTPException(429)
    return service.import_lab_report(db, user, repository_id, data)


@router.get(
    "/repositories/{repository_id}/assessments",
    response_model=c.DynamicAssessmentPage,
)
def list_assessments(
    repository_id: UUID, user: Actor, db: DB, limit: Limit = 20, offset: Offset = 0
):
    """List owner-scoped dynamic lab report imports for a repository."""
    return service.list_assessments(db, user, repository_id, limit=limit, offset=offset)


@router.get(
    "/assessments/{assessment_id}",
    response_model=c.DynamicAssessmentView,
)
def get_assessment(assessment_id: UUID, user: Actor, db: DB):
    """Fetch one owner-scoped sanitized dynamic lab report import."""
    return service.get_assessment(db, user, assessment_id)
