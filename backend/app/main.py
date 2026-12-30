import logging

from fastapi import FastAPI

from app.config import Settings, configure_logging

configure_logging(Settings())
app = FastAPI(title="SecureLen")
logging.getLogger(__name__).info("SecureLen API initialized")


@app.get("/health")
def health() -> dict[str, str]:
    """Process liveness only."""
    return {"status": "ok"}
