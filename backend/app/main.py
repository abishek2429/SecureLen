from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.exceptions import HTTPException

from app import api
from app.assessments.routes import router as assessments
from app.blue_team.routes import router as blue_team
from app.config import Settings, configure_logging
from app.dynamic.routes import router as dynamic
from app.github import routes as github
from app.github.webhooks import router as webhooks
from app.intelligence.routes import router as remediation
from app.red_team.routes import router as red_team
from app.reporting.routes import router as reporting
from app.schemas import Error
from app.security import ERRORS, EXCEPTIONS, SecurityMiddleware, handle
from app.sync.routes import router as synchronization


def create_app():
    cfg = Settings()
    configure_logging(cfg)
    docs = (
        cfg.docs_enabled
        if cfg.docs_enabled is not None
        else cfg.environment == "development"
    )
    app = FastAPI(
        title="SecureLen",
        version="1.0",
        openapi_url="/openapi.json" if docs else None,
        redirect_slashes=False,
    )
    app.state.settings = cfg
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-SecureLen",
            "X-SecureLen-Session",
        ],
        expose_headers=["X-Request-ID", "Retry-After", "WWW-Authenticate"],
    )
    app.add_middleware(SecurityMiddleware, settings=cfg)
    for kind in [HTTPException, *EXCEPTIONS]:
        app.add_exception_handler(kind, handle)
    app.add_exception_handler(github.Failure, github.github_error)
    for router in (
        api.auth,
        api.users,
        api.resources,
        api.health,
        github.integration,
        github.repositories,
        webhooks,
        synchronization,
        assessments,
        red_team,
        blue_team,
        remediation,
        dynamic,
        reporting,
    ):
        app.include_router(
            router,
            prefix="/api/v1",
            responses={
                status: {"model": Error, "description": message}
                for status, (_, message) in ERRORS.items()
            },
        )
    app.add_api_route("/health", api.live, tags=["Health"])
    return app


app = create_app()
