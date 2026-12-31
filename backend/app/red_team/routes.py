"""Thin owner-scoped HTTP routes for approval-gated Red Team evidence review."""

from uuid import UUID

from fastapi import APIRouter, HTTPException

from app.api import DB, Actor
from app.infrastructure import allowed
from app.red_team import contracts as c
from app.red_team import service
from app.sync.routes import Limit, Offset

router = APIRouter(prefix="/red-team", tags=["Red Team"])


@router.post("/reviews", response_model=c.ReviewView, status_code=201)
def request_review(data: c.ReviewRequest, user: Actor, db: DB):
    """Create a pending, scope-bounded Red Team review request."""
    if not allowed("red:" + str(user.id), 20):
        raise HTTPException(429)
    return service.request(db, user, data)


@router.get("/reviews", response_model=c.ReviewPage)
def list_reviews(
    user: Actor,
    db: DB,
    repository_id: UUID | None = None,
    vulnerability_id: UUID | None = None,
    status: c.Status | None = None,
    limit: Limit = 20,
    offset: Offset = 0,
):
    """List owner-scoped Red Team reviews."""
    return service.listing(
        db,
        user,
        repository_id=repository_id,
        vulnerability_id=vulnerability_id,
        status=status,
        limit=limit,
        offset=offset,
    )


@router.get("/reviews/{review_id}", response_model=c.ReviewView)
def get_review(review_id: UUID, user: Actor, db: DB):
    """Fetch one owner-scoped Red Team review and its traced evidence."""
    return service.get(db, user, review_id)


@router.post("/reviews/{review_id}/approve", response_model=c.ReviewView)
def approve_review(review_id: UUID, data: c.ApproveRequest, user: Actor, db: DB):
    """Explicitly approve a pending review and enqueue opaque worker tracing."""
    if not allowed("red:" + str(user.id), 20):
        raise HTTPException(429)
    return service.approve(db, user, review_id, data)


@router.post("/reviews/{review_id}/deny", response_model=c.ReviewView)
def deny_review(review_id: UUID, data: c.DenyRequest, user: Actor, db: DB):
    """Deny a pending review so no worker job is queued."""
    if not allowed("red:" + str(user.id), 20):
        raise HTTPException(429)
    return service.deny(db, user, review_id, data)


@router.post("/reviews/{review_id}/cancel", response_model=c.ReviewView)
def cancel_review(
    review_id: UUID, user: Actor, db: DB, data: c.CancelRequest | None = None
):
    """Cancel a pending or approved review before execution completes."""
    if not allowed("red:" + str(user.id), 20):
        raise HTTPException(429)
    return service.cancel(db, user, review_id, data)


@router.post("/reviews/{review_id}/decision", response_model=c.ReviewView)
def record_decision(review_id: UUID, data: c.DecisionRequest, user: Actor, db: DB):
    """Record a reviewer verdict bound to the exact frozen evidence digest."""
    if not allowed("red:" + str(user.id), 20):
        raise HTTPException(429)
    return service.decide(db, user, review_id, data)
