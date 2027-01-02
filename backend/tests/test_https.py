"""Browser session contract behind a real TLS proxy and production API settings."""

import json
import os
import socket
from datetime import UTC, datetime, timedelta
from secrets import compare_digest

import pytest
from browser_helpers import build_dashboard, button, register, serve
from https_browser import DENIED, HOST, MISMATCH, https_page, https_preview
from sqlalchemy import update

from app.accounts import digest
from app.database import session
from app.main import create_app
from app.models import AuthSession

pytestmark = pytest.mark.skipif(
    os.getenv("SECURELEN_TEST_POSTGRES") != "1"
    or os.getenv("SECURELEN_TEST_HTTPS") != "1",
    reason="Opt-in HTTPS browser test with disposable PostgreSQL and Redis",
)

REFRESH = "**/api/v1/auth/refresh"


@pytest.fixture
def secure_site(services, tmp_path, monkeypatch):
    site = build_dashboard(tmp_path)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        with https_preview(site, sock.getsockname()[1]) as (origin, env):
            monkeypatch.setenv("ENVIRONMENT", "production")
            monkeypatch.setenv("ORIGINS", json.dumps([origin]))
            monkeypatch.setenv("ALLOWED_HOSTS", json.dumps([HOST]))
            monkeypatch.setenv("GITHUB_ENABLED", "false")
            with serve(create_app(), sock), https_page(origin, env) as page:
                yield origin, page


def refresh_cookie(page):
    cookies = page.context.cookies()
    assert [c["name"] for c in cookies] == ["securelen_refresh"]
    cookie = cookies[0]
    assert cookie["httpOnly"] and cookie["secure"]
    assert cookie["sameSite"] == "Strict"
    assert cookie["domain"] == HOST and cookie["path"] == "/api/v1/auth"
    assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
    return cookie


def reject_replay(page, stale):
    page.context.add_cookies([stale])
    with page.expect_response(REFRESH) as attempt:
        page.evaluate("""async () => {
            await fetch('/api/v1/auth/refresh', {
                method: 'POST', headers: {'X-SecureLen': '1'}
            })
        }""")
    sent = attempt.value.request.header_value("cookie") or ""
    if not compare_digest(sent, "securelen_refresh=" + stale["value"]):
        pytest.fail("The browser did not send the replay cookie")
    assert attempt.value.status == 401


def test_https_session(secure_site):
    from playwright.sync_api import Error

    origin, page = secure_site
    live = origin + "/api/v1/health/live"
    denied = page.goto(live.replace(HOST, DENIED))
    assert denied.status == 400 and denied.json()["code"] == "bad_request"
    ok = page.goto(live)
    assert ok.status == 200
    assert ok.headers["strict-transport-security"] == "max-age=31536000"

    with page.expect_response(REFRESH) as anonymous:
        page.goto(origin)
    assert anonymous.value.status == 401
    register(page)
    original = refresh_cookie(page)
    assert (
        page.evaluate("""async () =>
        (await fetch('/api/v1/auth/refresh', {method: 'POST'})).status""")
        == 403
    )

    # Only expire this test user's bearer. A real 401 must trigger rotation and one retry.
    with session() as db, db.begin():
        expired = db.execute(
            update(AuthSession)
            .where(AuthSession.refresh_digest == digest(original["value"]))
            .values(access_until=datetime.now(UTC) - timedelta(seconds=1))
        )
        assert expired.rowcount == 1
    writes = []

    def record(response):
        if (
            response.url == origin + "/api/v1/projects"
            and response.request.method == "POST"
        ):
            writes.append(response)

    page.on("response", record)
    page.get_by_label("New project name").fill("HTTPS project")
    with page.expect_response(REFRESH) as renewed:
        button(page, "Create project").click()
    page.get_by_text("No repositories connected to this project").wait_for()
    assert [r.status for r in writes] == [401, 201]
    assert all(r.request.header_value("cookie") is None for r in writes)
    assert renewed.value.status == 200
    rotated = refresh_cookie(page)
    if compare_digest(original["value"], rotated["value"]):
        pytest.fail("Refresh cookie did not rotate")

    reject_replay(page, original)
    page.context.add_cookies([rotated])
    with page.expect_response(REFRESH) as restored:
        page.reload()
    assert restored.value.status == 200
    page.get_by_text("No repositories connected to this project").wait_for()
    current = refresh_cookie(page)
    if compare_digest(rotated["value"], current["value"]):
        pytest.fail("Reload reused the previous credential")

    with page.expect_response("**/api/v1/auth/logout") as logout:
        button(page, "Sign out").click()
    assert logout.value.status == 204
    button(page, "Create account").first.wait_for()
    assert not any(c["name"] == "securelen_refresh" for c in page.context.cookies())
    with page.expect_response(REFRESH) as after_logout:
        page.reload()
    assert after_logout.value.status == 401
    button(page, "Create account").first.wait_for()
    reject_replay(page, current)

    # Chromium navigates to an internal error page after certificate rejection.
    with pytest.raises(Error, match="ERR_CERT_COMMON_NAME_INVALID"):
        page.goto(live.replace(HOST, MISMATCH))
