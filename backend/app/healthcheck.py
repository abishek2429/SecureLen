"""Container-local liveness probe using the configured virtual host."""

import httpx

from app.config import Settings


def probe() -> httpx.Request:
    return httpx.Request(
        "GET",
        "http://127.0.0.1:8000/api/v1/health/live",
        headers={"Host": Settings().allowed_hosts[0]},
    )


if __name__ == "__main__":
    with httpx.Client(timeout=2, trust_env=False) as client:
        client.send(probe()).raise_for_status()
