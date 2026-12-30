from typing import Annotated
from uuid import UUID

from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, Query, Request, Response, Security
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials

from app.api import DB, Actor, bearer
from app.github import credentials as cred
from app.github import schemas as s
from app.github import service as svc
from app.github.config import configuration
from app.github.provider import Failure, GitHub

integration = APIRouter(prefix="/integrations/github", tags=["GitHub App"])
repositories = APIRouter(tags=["Repositories"])
PageNo = Annotated[int, Query(alias="page", ge=1, le=10000)]
Size = Annotated[int, Query(ge=1, le=100)]
Access = Annotated[HTTPAuthorizationCredentials, Security(bearer)]


def provider(request: Request, db: DB):
    config = configuration()
    if not config:
        raise Failure("github_not_configured")
    gh = GitHub(config)
    try:
        yield gh
    except (Failure, InvalidToken, ValueError, KeyError, TypeError) as exc:
        failure = (
            exc
            if isinstance(exc, Failure)
            else Failure(
                "github_credential_error"
                if isinstance(exc, InvalidToken)
                else "github_invalid_response"
            )
        )
        db.rollback()
        actor = getattr(request.state, "github_actor", None)
        if actor and failure.code in (
            "github_refresh_failed",
            "github_credential_error",
        ):
            svc.revoke_links(db, actor)
        svc.audit(
            db,
            actor,
            failure.code,
            request.state.request_id,
        )
        db.commit()
        raise failure from None
    finally:
        gh.client.close()


Provider = Annotated[GitHub, Depends(provider)]


async def github_error(request: Request, exc: Failure):
    messages = {
        400: "Authorization expired or invalid. Start again.",
        401: "Session expired.",
        403: "GitHub authorization denied or expired. Check permissions and reauthorize.",
        404: "GitHub resource not available.",
        409: "Connection conflict. Check the existing identity or repository link.",
        429: "GitHub rate limit reached.",
        503: "GitHub integration unavailable.",
    }
    headers = (
        {"Retry-After": str(exc.retry)}
        if exc.retry and str(exc.retry).isdigit()
        else {}
    )
    return JSONResponse(
        {
            "code": exc.code,
            "message": messages[exc.status],
            "request_id": request.state.request_id,
        },
        status_code=exc.status,
        headers=headers,
    )


@integration.get("/status")
def status(user: Actor, db: DB) -> s.Status:
    return s.Status(available=configuration() is not None, linked=svc.linked(db, user))


@integration.post("/authorize")
def authorize(
    user: Actor, db: DB, gh: Provider, access: Access, response: Response
) -> s.Redirect:
    return s.Redirect(
        url=cred.begin(db, user, access.credentials, gh, response, "oauth")
    )


@integration.post("/install")
def install(
    user: Actor, db: DB, gh: Provider, access: Access, response: Response
) -> s.Redirect:
    cred.credentials(db, user, gh)
    return s.Redirect(
        url=cred.begin(db, user, access.credentials, gh, response, "install")
    )


def finish(db, user, request, gh, action):
    svc.audit(db, user.id, action, request.state.request_id)
    db.commit()
    response = RedirectResponse(gh.cfg.frontend_redirect_url, status_code=303)
    response.delete_cookie(
        cred.COOKIE,
        path=cred.PREFIX,
        secure=gh.cfg.callback_url.startswith("https:"),
        httponly=True,
        samesite="lax",
    )
    return response


@integration.get("/callback", response_class=RedirectResponse, status_code=303)
def callback(
    request: Request,
    db: DB,
    gh: Provider,
    state: str = "",
    code: str = "",
    error: str = "",
):
    user, proof = cred.consume(db, request, gh, "oauth")
    cred.link(db, user, gh, code, proof)
    return finish(db, user, request, gh, "authorized")


@integration.get(
    "/installation/callback", response_class=RedirectResponse, status_code=303
)
def setup(
    request: Request,
    db: DB,
    gh: Provider,
    state: str = "",
    installation_id: s.ExternalID | None = None,
):
    user, _ = cred.consume(db, request, gh, "install")
    if not installation_id:
        raise Failure("github_denied", 403)
    _, token = cred.credentials(db, user, gh)
    gh.installation(token, installation_id)
    return finish(db, user, request, gh, "installation_verified")


def page(result, number, size):
    items, more = result
    return {"items": items, "page": number, "per_page": size, "has_more": more}


@integration.get("/installations", response_model=s.Page[s.Installation])
def installations(
    user: Actor, db: DB, gh: Provider, page_number: PageNo = 1, per_page: Size = 30
):
    return page(
        svc.discover(db, user, gh, page_number, per_page), page_number, per_page
    )


@integration.get(
    "/installations/{installation_id}/repositories", response_model=s.Page[s.Discovered]
)
def discovery(
    installation_id: s.ExternalID,
    user: Actor,
    db: DB,
    gh: Provider,
    page_number: PageNo = 1,
    per_page: Size = 30,
    q: Annotated[str, Query(max_length=100)] = "",
):
    """Filter full names within the requested GitHub page."""
    return page(
        svc.discover(db, user, gh, page_number, per_page, installation_id, q),
        page_number,
        per_page,
    )


@repositories.post(
    "/projects/{project_id}/repositories", response_model=s.ConnectedLink
)
def connect(
    project_id: UUID,
    data: s.Connect,
    user: Actor,
    db: DB,
    gh: Provider,
    request: Request,
):
    """Require repository administrator permission and explicit assessment authorization."""
    repo, job = svc.connect(db, user, gh, project_id, data, request.state.request_id)
    return s.ConnectedLink(
        **s.Link.model_validate(repo, from_attributes=True).model_dump(),
        synchronization_job_id=job.id if job else None,
        synchronization_status=job.status if job else "CURRENT",
    )


@repositories.get("/projects/{project_id}/repositories", response_model=s.Page[s.Link])
def listing(
    project_id: UUID, user: Actor, db: DB, page_number: PageNo = 1, per_page: Size = 30
):
    return page(
        svc.listing(db, user, project_id, page_number, per_page), page_number, per_page
    )


@repositories.get("/repositories/{repository_id}", response_model=s.Link)
def details(repository_id: UUID, user: Actor, db: DB):
    return svc.local(db, user, repository_id)


@repositories.get(
    "/repositories/{repository_id}/branches", response_model=s.Page[s.Head]
)
def branches(
    repository_id: UUID,
    user: Actor,
    db: DB,
    gh: Provider,
    request: Request,
    page_number: PageNo = 1,
    per_page: Size = 30,
):
    return page(
        svc.operate(
            db,
            user,
            gh,
            repository_id,
            request.state.request_id,
            pagination=(page_number, per_page),
        ),
        page_number,
        per_page,
    )


@repositories.patch("/repositories/{repository_id}/monitoring", response_model=s.Link)
def monitoring(
    repository_id: UUID,
    data: s.Monitor,
    user: Actor,
    db: DB,
    gh: Provider,
    request: Request,
):
    return svc.operate(
        db, user, gh, repository_id, request.state.request_id, monitor=data
    )


@repositories.post("/repositories/{repository_id}/verify-access", response_model=s.Link)
def verify(repository_id: UUID, user: Actor, db: DB, gh: Provider, request: Request):
    return svc.operate(db, user, gh, repository_id, request.state.request_id)


@repositories.delete("/repositories/{repository_id}", status_code=204)
def disconnect(repository_id: UUID, user: Actor, db: DB, request: Request):
    svc.disconnect(db, user, repository_id, request.state.request_id)
