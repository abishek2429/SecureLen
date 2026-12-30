import secrets

import httpx
import pytest

from app.main import create_app


@pytest.mark.anyio
async def test_http_boundary(caplog, monkeypatch):
    app = create_app()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost"
    ) as client:
        live = await client.get("/api/v1/health/live")
        assert live.json() == {"status": "ok"}
        assert live.headers["x-content-type-options"] == "nosniff"
        assert (
            await client.get("/health", headers={"Host": "other.invalid"})
        ).status_code == 400
        assert (await client.post("/api/v1/auth/refresh")).status_code == 403
        denied = await client.post(
            "/api/v1/auth/refresh",
            headers={"X-SecureLen": "1", "Origin": "https://other.invalid"},
        )
        assert (
            denied.status_code == 403
            and "access-control-allow-origin" not in denied.headers
        )
        assert denied.json()["request_id"] == denied.headers["x-request-id"]
        assert denied.headers["x-request-id"] != live.headers["x-request-id"]
        assert (
            await client.post("/api/v1/auth/login", content=b"x" * 65537)
        ).status_code == 413
        secret = secrets.token_hex(32)

        def fail():
            raise RuntimeError(secret)

        monkeypatch.setattr("app.api.check_dependencies", fail)
        failed = await client.get(
            "/api/v1/health/ready", headers={"Authorization": "Bearer " + secret}
        )
        assert failed.status_code == 500
        assert secret not in failed.text + caplog.text
        schema = (await client.get("/openapi.json")).json()
        assert schema["paths"]["/api/v1/users/me"]["get"]["security"]
        assert schema["paths"]["/api/v1/auth/refresh"]["post"]["security"]


def test_production_defaults(monkeypatch):
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ORIGINS", '["https://example.org"]')
    monkeypatch.delenv("DOCS_ENABLED", raising=False)
    app = create_app()
    assert app.openapi_url is None
