import asyncio
from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    Security,
)
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app import accounts, projects
from app import schemas as s
from app.database import session
from app.infrastructure import check_dependencies, retry_after
from app.models import User


def database():
    with session() as db:
        yield db


DB = Annotated[Session, Depends(database)]
bearer = HTTPBearer(auto_error=False)
cookie = APIKeyCookie(name="securelen_refresh", auto_error=False)


def principal(
    request: Request,
    db: DB,
    auth: Annotated[HTTPAuthorizationCredentials | None, Security(bearer)],
):
    user = accounts.current_user(db, auth.credentials if auth else "")
    request.state.github_actor = user.id
    return user


Actor = Annotated[User, Depends(principal)]
Refresh = Annotated[str | None, Security(cookie)]
ExpectedSession = Annotated[
    UUID | None,
    Header(
        alias="X-SecureLen-Session",
        description="Reject a cookie belonging to a different session. Omit on initial restore.",
    ),
]


def guard(
    request: Request,
    x_securelen: Annotated[
        str | None, Header(description="Send 1 on all authentication requests")
    ] = None,
):
    cfg = request.app.state.settings
    origin = request.headers.get("origin")
    if x_securelen != "1" or (origin is not None and origin not in cfg.origins):
        raise HTTPException(403)
    delay = retry_after(
        request.client.host if request.client else "unknown", cfg.auth_limit
    )
    if delay:
        raise HTTPException(429, headers={"Retry-After": str(delay)})


def set_session(request, response, issued):
    token, refresh, expiry = issued
    response.set_cookie(
        "securelen_refresh",
        refresh,
        httponly=True,
        samesite="strict",
        secure=request.app.state.settings.environment == "production",
        path="/api/v1/auth",
        expires=expiry,
    )
    return token


auth = APIRouter(prefix="/auth", tags=["Authentication"], dependencies=[Depends(guard)])
users = APIRouter(prefix="/users", tags=["Users"])
resources = APIRouter(prefix="/projects", tags=["Projects"])
health = APIRouter(prefix="/health", tags=["Health"])


@auth.post("/register", status_code=201, response_model=s.Profile)
def register(data: s.Register, db: DB):
    return accounts.register(db, data)


@auth.post("/login", response_model=s.Token)
def login(data: s.Login, db: DB, request: Request, response: Response):
    return set_session(request, response, accounts.login(db, data))


@auth.post("/refresh", response_model=s.Token)
def refresh(
    db: DB,
    request: Request,
    response: Response,
    credential: Refresh,
    expected: ExpectedSession = None,
):
    """Rotate the refresh cookie and invalidate the previous access token."""
    return set_session(
        request, response, accounts.renew(db, credential or "", expected)
    )


@auth.post("/logout", status_code=204)
def logout(
    db: DB,
    request: Request,
    response: Response,
    credential: Refresh,
    expected: ExpectedSession = None,
):
    accounts.logout(db, credential or "", expected)
    response.delete_cookie(
        "securelen_refresh",
        path="/api/v1/auth",
        secure=request.app.state.settings.environment == "production",
        httponly=True,
        samesite="strict",
    )


@users.get("/me", response_model=s.Profile)
def profile(user: Actor):
    return user


@users.patch("/me", response_model=s.Profile)
def update_profile(data: s.ProfileUpdate, user: Actor, db: DB):
    return accounts.update_profile(db, user, data)


@resources.post("", response_model=s.ProjectView, status_code=201)
def create_project(data: s.ProjectCreate, user: Actor, db: DB):
    return projects.create(db, user, data)


@resources.get("", response_model=s.Page)
def list_projects(
    user: Actor,
    db: DB,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0, le=1000000),
):
    """Active projects, newest first. Total counts all matching rows before pagination."""
    return projects.page(db, user, limit, offset)


@resources.get("/{project_id}", response_model=s.ProjectView)
def project(project_id: UUID, user: Actor, db: DB):
    return projects.get(db, user, project_id)


@resources.patch("/{project_id}", response_model=s.ProjectView)
def update_project(project_id: UUID, data: s.ProjectUpdate, user: Actor, db: DB):
    return projects.update(db, user, project_id, data)


@resources.delete("/{project_id}", status_code=204)
def archive_project(project_id: UUID, user: Actor, db: DB):
    """Archive the project while retaining its name and assessment history."""
    projects.archive(db, user, project_id)


@health.get("/live")
def live() -> s.Health:
    return s.Health()


@health.get("/ready")
async def ready() -> s.Health:
    try:
        async with asyncio.timeout(4):
            healthy = await asyncio.to_thread(check_dependencies)
    except TimeoutError:
        raise HTTPException(503) from None
    if not healthy:
        raise HTTPException(503)
    return s.Health()
