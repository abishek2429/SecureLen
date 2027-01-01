"""Container-local health probe using the configured virtual host."""

import argparse

import httpx

from app.config import Settings


def probe(*, ready: bool = False) -> httpx.Request:
    path = "ready" if ready else "live"
    return httpx.Request(
        "GET",
        f"http://127.0.0.1:8000/api/v1/health/{path}",
        headers={"Host": Settings().allowed_hosts[0]},
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ready", action="store_true")
    args = parser.parse_args()
    try:
        with httpx.Client(timeout=4 if args.ready else 2, trust_env=False) as client:
            client.send(probe(ready=args.ready)).raise_for_status()
    except (httpx.HTTPError, ValueError):
        raise SystemExit("Health probe failed") from None
