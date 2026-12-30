import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from helpers import account
from sqlalchemy import select

from app.config import Settings
from app.database import session
from app.github import routes
from app.github.config import PREFIX, Configuration, GitHubSettings
from app.github.credentials import COOKIE, flow_key
from app.github.provider import Failure, GitHub
from app.models import AuditLog, GitHubIdentity, Repository, Scan

integration = pytest.mark.skipif(
    os.getenv("SECURELEN_TEST_POSTGRES") != "1",
    reason="Requires disposable PostgreSQL/Redis",
)
pytestmark = pytest.mark.anyio
callback = PREFIX + "/callback"
inst = PREFIX + "/installations"
connect = {"installation_id": 11, "github_repository_id": 21, "confirm_authority": True}


@pytest.fixture
def config(tmp_path):
    key = generate_private_key(public_exponent=65537, key_size=2048)
    file = tmp_path / "test.pem"
    file.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    return Configuration(
        GitHubSettings(
            _env_file=None,
            enabled=True,
            app_id=1,
            app_slug="test",
            client_id="test",
            client_secret=secrets.token_hex(20),
            private_key_file=file,
            encryption_keys=Fernet.generate_key().decode(),
            callback_url="http://localhost" + callback,
            setup_url="http://localhost" + PREFIX + "/installation/callback",
            frontend_redirect_url="http://localhost:5173/",
        ),
        Settings(_env_file=None),
    )


@pytest.fixture
def fake(config, monkeypatch):
    f = SimpleNamespace(
        user=secrets.randbits(50) + 1,
        secret=secrets.token_urlsafe(),
        admin=True,
        suspended=False,
        revoked=False,
        name="project",
        renewals=0,
        owner=31,
        missing=False,
        issued=0,
    )

    def handler(req):
        path = req.url.path
        assert req.url.scheme == "https"
        assert req.url.host == (
            "github.com" if path == "/login/oauth/access_token" else "api.github.com"
        )
        installation = {
            "id": 11,
            "app_id": 1,
            "account": {"login": "org", "type": "Organization", "id": f.owner},
            "suspended_at": "date" if f.suspended else None,
        }
        repo = {
            "id": 21,
            "owner": installation["account"],
            "name": f.name,
            "full_name": "org/" + f.name,
            "description": None,
            "visibility": "private",
            "default_branch": "main",
            "language": "Python",
            "archived": False,
            "fork": False,
            "updated_at": "2026-01-01T00:00:00Z",
            "permissions": {"admin": f.admin},
        }
        head = {"name": "main", "commit": {"sha": getattr(f, "sha", "a" * 40)}}
        if path == "/login/oauth/access_token":
            fields = json.loads(req.content)
            if "refresh_token" in fields:
                f.renewals += 1
            else:
                assert (
                    len(fields["code_verifier"]) == 64
                    and fields["redirect_uri"] == config.cfg.callback_url
                )
            result = {
                "access_token": f.secret,
                "refresh_token": secrets.token_hex(16),
                "expires_in": 28800,
                "refresh_token_expires_in": 15897600,
            }
        elif path == "/user":
            result = {"id": f.user}
        elif path == "/user/installations":
            result = {
                "installations": [] if f.revoked else [installation],
                "total_count": 1,
            }
        elif path == "/app/installations/11":
            result = installation
        elif path == "/user/installations/11/repositories":
            public = {
                **repo,
                "visibility": "public",
                "id": 22,
                "name": "public",
                "full_name": "org/public",
            }
            result = {
                "repositories": [public if req.url.params["page"] == "2" else repo],
                "total_count": 2,
            }
        elif path == "/repos/org/" + f.name:
            result = repo
        elif path == "/app/installations/11/access_tokens":
            f.issued += 1
            assert json.loads(req.content) == {
                "repository_ids": [21],
                "permissions": {"metadata": "read", "contents": "read"},
            }
            result = {
                "repositories": [repo],
                "permissions": json.loads(req.content)["permissions"],
                "token": secrets.token_hex(20),
                "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            }
        elif path.endswith("/branches"):
            result = [head]
        elif "/branches/" in path:
            if f.missing:
                return httpx.Response(404)
            result = {**head, "name": path.split("/branches/")[1]}
        else:
            raise AssertionError(path)
        return httpx.Response(200, json=result)

    f.transport = httpx.MockTransport(handler)
    monkeypatch.setattr(routes, "configuration", lambda: config)
    monkeypatch.setattr(routes, "GitHub", lambda cfg: GitHub(cfg, f.transport))
    return f


async def start(client, action="authorize"):
    r = await client.post(PREFIX + "/" + action)
    assert r.status_code == 200, r.text
    url = urlsplit(r.json()["url"])
    assert url.hostname == "github.com"
    params = parse_qs(url.query)
    if action == "authorize":
        assert params["code_challenge_method"] == ["S256"]
    return params["state"][0]


async def link(client):
    await account(client)
    r = await client.get(
        callback, params={"state": await start(client), "code": secrets.token_hex(10)}
    )
    assert r.status_code == 303, r.text
    assert r.headers["location"] == "http://localhost:5173/"


async def project(client):
    response = await client.post(
        "/api/v1/projects", json={"name": secrets.token_hex(8)}
    )
    return "/api/v1/projects/" + response.json()["id"] + "/repositories"


@integration
async def test_flow(client, services, fake, caplog):
    await account(client)
    state = await start(client)
    assert (await client.get(callback, params={"state": "x" * 43})).status_code == 400
    services.expire(flow_key(state, client.cookies[COOKIE]), 0)
    assert (await client.get(callback, params={"state": state})).status_code == 400
    assert (
        await client.get(
            callback, params={"state": await start(client), "error": "access_denied"}
        )
    ).status_code == 403
    proof = await start(client)
    params = {
        "state": proof,
        "code": secrets.token_hex(20),
        "redirect_uri": "https://evil.invalid",
    }
    browser = client.cookies[COOKIE]
    r = await client.get(callback, params=params)
    assert r.status_code == 303 and r.headers["location"] == "http://localhost:5173/"
    assert (
        await client.get(
            callback, params=params, headers={"cookie": COOKIE + "=" + browser}
        )
    ).status_code == 400
    assert (await client.get(PREFIX + "/status")).json()["linked"]
    with session() as db:
        row = db.scalar(
            select(GitHubIdentity).where(GitHubIdentity.github_id == fake.user)
        )
        assert fake.secret.encode() not in row.credentials
        payload = json.loads(routes.configuration().box.decrypt(row.credentials))
        payload["until"] = 0
        row.credentials = routes.configuration().box.encrypt(
            json.dumps(payload).encode()
        )
        db.commit()
    assert (await client.get(inst)).status_code == 200
    assert fake.renewals == 1
    for iid, status in [(99, 403), (11, 303)]:
        r = await client.get(
            PREFIX + "/installation/callback",
            params={"state": await start(client, "install"), "installation_id": iid},
        )
        assert r.status_code == status, r.text
    await account(client)
    assert (await client.get(inst)).status_code == 403
    assert (
        await client.get(
            callback, params={"state": await start(client), "code": "test"}
        )
    ).status_code == 409
    assert fake.secret not in caplog.text


@integration
async def test_connections(client, fake):
    await link(client)
    path = await project(client)
    discovery = inst + "/11/repositories"
    for number, visibility in [(1, "private"), (2, "public")]:
        r = await client.get(discovery, params={"page": number, "per_page": 1})
        assert r.status_code == 200, r.text
        assert r.json()["items"][0]["visibility"] == visibility
    assert (
        await client.post(path, json={**connect, "confirm_authority": False})
    ).status_code == 422
    fake.admin = False
    assert (await client.post(path, json=connect)).status_code == 403
    fake.admin = True
    r = await client.post(path, json=connect)
    assert r.status_code == 200, r.text
    row = r.json()
    assert (
        row["awaiting_initial_assessment"]
        and row["branches"][0]["observed_sha"] == "a" * 40
    )
    assert (await client.post(path, json=connect)).json()["id"] == row["id"]
    assert (await client.post(await project(client), json=connect)).json()["id"] != row[
        "id"
    ]
    assert len((await client.get(path)).json()["items"]) == 1
    assert (await client.get(discovery)).json()["items"][0]["connected"]
    url = "/api/v1/repositories/" + row["id"]
    assert (await client.get(url + "/branches")).json()["items"][0]["monitoring"]
    for enabled in (True, False, True):
        r = await client.patch(
            url + "/monitoring", json={"branch": "topic/one", "enabled": enabled}
        )
        assert r.status_code == 200, r.text
        assert (
            next(
                b["monitoring"]
                for b in r.json()["branches"]
                if b["name"] == "topic/one"
            )
            == enabled
        )
    fake.name = "renamed"
    assert (await client.post(url + "/verify-access")).json()["github_metadata"][
        "name"
    ] == "renamed"
    fake.missing = True
    assert (
        await client.patch(
            url + "/monitoring", json={"branch": "topic/one", "enabled": True}
        )
    ).status_code == 404
    assert any(b["missing"] for b in (await client.get(url)).json()["branches"])
    fake.missing = False
    owner = client.headers["Authorization"]
    await account(client)
    assert (await client.get(url)).status_code == 404
    assert (await client.delete(url)).status_code == 404
    assert (await client.post(path, json=connect)).status_code == 404
    client.headers["Authorization"] = owner
    assert (await client.delete(url)).status_code == 204
    assert (await client.get(url + "/branches")).status_code == 409
    with session() as db:
        repo = db.get(Repository, row["id"])
        assert repo.installation_id is None and all(
            not b.monitoring and not b.baseline_scan_id for b in repo.branches
        )
        assert db.scalar(select(Scan)) is None
        assert db.scalar(
            select(AuditLog).where(
                AuditLog.action == "github.disconnected",
                AuditLog.resource_id == repo.id,
            )
        )


@integration
@pytest.mark.parametrize(
    ("flag", "status"),
    [
        ("suspended", "INSTALLATION_SUSPENDED"),
        ("revoked", "ACCESS_REVOKED"),
        ("owner", "ACCESS_REVOKED"),
    ],
)
async def test_access_loss(client, fake, flag, status):
    await link(client)
    row = (await client.post(await project(client), json=connect)).json()
    url = "/api/v1/repositories/" + row["id"]
    setattr(fake, flag, 55 if flag == "owner" else True)
    assert (await client.post(url + "/verify-access")).status_code == 403
    assert (await client.get(url)).json()["status"] == status


@integration
async def test_disabled(client, monkeypatch):
    await account(client)
    monkeypatch.setattr(routes, "configuration", lambda: None)
    assert not (await client.get(PREFIX + "/status")).json()["available"]
    assert (await client.post(PREFIX + "/authorize")).status_code == 503


async def test_provider(config, fake):
    gh = GitHub(config, fake.transport)
    claims = jwt.decode(
        gh.app_jwt(),
        config.key.public_key(),
        algorithms=["RS256"],
        issuer=config.cfg.client_id,
    )
    assert claims["exp"] - claims["iat"] <= 600
    token = gh.installation_token(11, 21)
    assert token == gh.installation_token(11, 21)
    gh.tokens[11, 21] = (token, datetime.now(UTC))
    assert token != gh.installation_token(11, 21) and fake.issued == 2
    with pytest.raises(ValueError):
        Configuration(
            config.cfg.model_copy(
                update={"frontend_redirect_url": "https://evil.invalid"}
            ),
            Settings(),
        )


async def test_provider_errors(config):
    attempts = []

    def reply(request):
        attempts.append(request)
        if len(attempts) < 3:
            raise httpx.ReadTimeout("private")
        return httpx.Response(403, headers={"Retry-After": "45"})

    gh = GitHub(config, httpx.MockTransport(reply))
    with pytest.raises(Failure) as caught:
        gh.call("user", "fixture")
    assert caught.value.retry == 45 and len(attempts) == 3


@integration
async def test_callback_requires_browser_and_session(client, fake):
    await account(client)
    state = await start(client)
    params = {"state": state, "code": secrets.token_hex(20)}
    assert (
        await client.get(
            callback,
            params=params,
            headers={"cookie": COOKIE + "=" + secrets.token_urlsafe(48)},
        )
    ).status_code == 400
    assert (await client.post("/api/v1/auth/logout")).status_code == 204
    assert (await client.get(callback, params=params)).status_code == 400
    with session() as db:
        assert (
            db.scalar(
                select(GitHubIdentity).where(GitHubIdentity.github_id == fake.user)
            )
            is None
        )


@integration
async def test_expired_grant(client, fake, config):
    await link(client)
    repo = (await client.post(await project(client), json=connect)).json()
    with session() as db, db.begin():
        identity = db.scalar(
            select(GitHubIdentity).where(GitHubIdentity.github_id == fake.user)
        )
        payload = json.loads(config.box.decrypt(identity.credentials))
        payload["end"] = 0
        identity.credentials = config.box.encrypt(json.dumps(payload).encode())
    assert (await client.get(inst)).status_code == 403
    result = (await client.get("/api/v1/repositories/" + repo["id"])).json()
    assert (
        result["status"] == "ACCESS_REVOKED" and not result["branches"][0]["monitoring"]
    )


async def test_no_redirect_or_retry_on_denial(config):
    calls = []

    def respond(request):
        calls.append(request)
        return httpx.Response(302, headers={"location": "https://other.invalid"})

    gh = GitHub(config, httpx.MockTransport(respond))
    with pytest.raises(Failure):
        gh.call("user", secrets.token_hex(32))
    assert len(calls) == 1
