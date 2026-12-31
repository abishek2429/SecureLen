"""Thin owner-scoped routes for offline guidance, optional AI suggestions and fix retests."""

from uuid import UUID

from fastapi import APIRouter, HTTPException

from app.api import DB, Actor
from app.infrastructure import allowed
from app.intelligence import assistant
from app.verification import service as verify

router = APIRouter(prefix="/remediation", tags=["Remediation & Verification"])


@router.get(
    "/findings/{vulnerability_id}/guidance",
    response_model=assistant.GuidanceResponse,
)
def offline_guidance(vulnerability_id: UUID, user: Actor, db: DB):
    """Return offline playbook guidance without invoking any AI provider."""
    return assistant.get_guidance(db, user, vulnerability_id)


@router.post(
    "/findings/{vulnerability_id}/suggest",
    response_model=assistant.SuggestionResponse,
    status_code=201,
)
def ai_suggest(
    vulnerability_id: UUID, data: assistant.SuggestRequest, user: Actor, db: DB
):
    """Request an opt-in, grounded advisory suggestion. Never patches code."""
    if not allowed("ai:" + str(user.id), 10):
        raise HTTPException(429)
    return assistant.suggest_remediation(db, user, vulnerability_id, data)


@router.post(
    "/findings/{vulnerability_id}/verify",
    response_model=verify.FixVerifyResponse,
)
def verify_fix(
    vulnerability_id: UUID, data: verify.FixVerifyRequest, user: Actor, db: DB
):
    """Run offline, scoped fix retest verification against a covering scan."""
    if not allowed("verify:" + str(user.id), 30):
        raise HTTPException(429)
    return verify.verify_fix(db, user, vulnerability_id, data)
