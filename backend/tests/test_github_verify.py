"""Read-only operator checks on mock GitHub and disposable local services."""

import secrets
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import SecretStr
from test_github import config as config  # noqa: PLC0414
from test_github import fake as fake  # noqa: PLC0414
from test_github import integration
from test_storage import commit
from test_sync import remote as remote  # noqa: PLC0414
from test_sync import setup as setup  # noqa: PLC0414
from test_webhooks import URL, initialize, items, tick
from test_webhooks import push as push  # noqa: PLC0414

from app.github import verify
from app.github.provider import GitHub
from app.sync import engine

HOOK = "https://hooks.example.org" + URL


@pytest.fixture
def provider(config, monkeypatch):
    if not config.cfg.webhook_secret:
        config.cfg.webhook_secret = SecretStr(secrets.token_hex(32))
    monkeypatch.setenv("ALLOWED_HOSTS", '["localhost","hooks.example.org"]')
    monkeypatch.setattr(verify, "configuration", lambda: config)
    responses = {
        "/app": {
            "id": 1,
            "slug": "test",
            "client_id": "test",
            "permissions": {"metadata": "read", "contents": "read"},
            "events": ["push"],
        },
        "/app/hook/config": {
            "url": HOOK,
            "content_type": "json",
            "insecure_ssl": "0",
            "secret": "********",
        },
        "/app/hook/deliveries": [],
    }
    calls = []

    def handler(request):
        assert request.method == "GET" and request.url.host == "api.github.com"
        assert request.url.scheme == "https" and request.headers[
            "Authorization"
        ].startswith("Bearer ")
        calls.append(request.url.path)
        return httpx.Response(200, json=responses[request.url.path])

    monkeypatch.setattr(
        verify, "GitHub", lambda cfg: GitHub(cfg, httpx.MockTransport(handler))
    )
    return responses, calls


def refused(args):
    with pytest.raises(SystemExit) as stop:
        verify.main(args)
    assert stop.value.code == 1


def test_configuration(provider, config, capsys, monkeypatch):
    responses, calls = provider
    verify.main(["local"])
    refused(["app", "--webhook", "https://elsewhere.example.org" + URL])
    assert not calls
    verify.main(["app", "--webhook", HOOK])
    assert calls == ["/app", "/app/hook/config"]
    marker = secrets.token_hex(16)
    responses["/app/hook/config"] = {"url": marker}
    refused(["app", "--webhook", HOOK])
    config.cfg.webhook_secret = config.cfg.client_secret
    refused(["local"])
    config.cfg.webhook_secret = None
    refused(["local"])
    monkeypatch.setattr(verify, "configuration", lambda: None)
    refused(["local"])
    captured = capsys.readouterr()
    assert marker not in captured.err + captured.out


@pytest.mark.parametrize(
    ("path", "change"),
    [
        ("/app", {"id": 23}),
        ("/app", {"events": ["issues"]}),
        ("/app", {"permissions": {"contents": "write", "metadata": "read"}}),
        ("/app/hook/config", {"secret": ""}),
        ("/app/hook/config", {"insecure_ssl": 1}),
        ("/app/hook/config", {"content_type": "form"}),
        ("/app/hook/config", {"url": HOOK + "/other"}),
    ],
)
def test_registration_mismatch(provider, path, change):
    provider[0][path].update(change)
    refused(["app", "--webhook", HOOK])


@integration
@pytest.mark.anyio
async def test_verify_push(client, setup, push, remote, fake, provider, capsys):
    responses, calls = provider
    url = await initialize(client, setup)
    connection = url.split("/")[-1]
    (remote / "source").write_text("synthetic update")
    fake.sha = commit(remote)
    guid = str(uuid4())
    signed = push(delivery=guid)
    args = [
        "push",
        "--webhook",
        HOOK,
        "--connection",
        connection,
        "--delivery",
        guid,
        "--branch",
        "main",
        "--sha",
        fake.sha,
    ]
    assert (await client.post(URL, **signed)).status_code == 202
    refused(args)
    assert "/app/hook/deliveries" not in calls
    tick()
    job = items(signed)[0].job_id
    engine.run(str(job), "FETCH")
    tick()
    assert verify.receipt(UUID(connection), UUID(guid), "main", fake.sha) == (21, 11)
    refused(args)
    deliveries = responses["/app/hook/deliveries"]
    original = {
        "guid": guid,
        "repository_id": 21,
        "installation_id": 11,
        "event": "push",
        "status_code": 202,
        "redelivery": False,
    }
    for field, value in [
        ("repository_id", 22),
        ("installation_id", 12),
        ("guid", str(uuid4())),
        ("status_code", 403),
        ("event", "ping"),
    ]:
        deliveries[:] = [{**original, field: value}]
        refused(args)
    deliveries[:] = [original]
    verify.main(args)
    for flag, value in [
        ("--connection", str(uuid4())),
        ("--delivery", str(uuid4())),
        ("--sha", "b" * 40),
        ("--branch", "other"),
    ]:
        altered = args.copy()
        altered[altered.index(flag) + 1] = value
        refused(altered)
    refused([*args, "--redelivered"])
    assert (await client.post(URL, **signed)).status_code == 202
    tick()
    assert [row.job_id for row in items(signed)] == [job]
    deliveries.append({**original, "redelivery": True})
    verify.main([*args, "--redelivered"])
    assert (await client.delete(url)).status_code == 204
    refused(args)
    output = capsys.readouterr()
    assert "redelivered" in output.out
    assert all(
        value not in output.out + output.err
        for value in (fake.sha, guid, connection, fake.secret)
    )


def test_auth_failure_redacted(provider, monkeypatch, capsys):
    private_marker = secrets.token_hex(16)

    def denied(req):
        return httpx.Response(401, json={"message": private_marker})

    monkeypatch.setattr(
        verify, "GitHub", lambda cfg: GitHub(cfg, httpx.MockTransport(denied))
    )
    refused(["app", "--webhook", HOOK])
    captured = capsys.readouterr()
    assert "GitHub request failed" in captured.err
    assert private_marker not in captured.out + captured.err
