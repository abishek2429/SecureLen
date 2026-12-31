import asyncio

import httpx

from app.main import app


def test_health():
    async def request():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost"
        ) as client:
            return await client.get("/health")

    response = asyncio.run(request())
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_production_probe_keeps_host_validation(monkeypatch):
    from app.healthcheck import probe
    from app.main import create_app

    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("ALLOWED_HOSTS", '["securelen.example.org"]')
    monkeypatch.setenv("ORIGINS", '["https://securelen.example.org"]')

    async def request():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=create_app())
        ) as client:
            check = probe()
            assert check.url.host == "127.0.0.1"
            assert (await client.get(check.url)).status_code == 400
            assert (await client.send(check)).status_code == 200

    asyncio.run(request())
