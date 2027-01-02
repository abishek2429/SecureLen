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


def expire_access(cookie):
    with session() as db, db.begin():
        expired = db.execute(
            update(AuthSession)
            .where(AuthSession.refresh_digest == digest(cookie["value"]))
            .values(access_until=datetime.now(UTC) - timedelta(seconds=1))
        )
        assert expired.rowcount == 1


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
    expire_access(original)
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


def signed_in_tabs(origin, first):
    first.goto(origin)
    register(first)
    second = first.context.new_page()
    second.goto(origin)
    second.get_by_label("New project name").wait_for()
    return second


def expired_write(page, name):
    page.get_by_label("New project name").fill(name)
    with page.expect_response(
        lambda r: r.url.endswith("/api/v1/projects") and r.status == 401
    ):
        button(page, "Create project").click()


def hold_renewal(first):
    pending = []
    first.route(REFRESH, lambda route: pending.append(route), times=1)
    with first.expect_request(REFRESH):
        expired_write(first, "First tab")
    # Dispatch the intercepted request while the page waits for the server.
    first.wait_for_function(
        "async () => (await navigator.locks.query()).held.length > 0"
    )
    assert len(pending) == 1
    return pending[0]


def assert_signed_out(*pages):
    for page in pages:
        button(page, "Create account").first.wait_for(timeout=5000)
        assert page.get_by_label("Active project").count() == 0
        assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
    assert not any(c["name"] == "securelen_refresh" for c in pages[0].context.cookies())


def test_two_tab_session(secure_site):
    origin, first = secure_site
    second = signed_in_tabs(origin, first)
    original = refresh_cookie(second)
    expire_access(original)

    # Both tabs encounter a 401 before either receives a replacement cookie.
    held = hold_renewal(first)
    expired_write(second, "Second tab")

    def loaded(response):
        return (
            response.url.partition("?")[0].endswith("/repositories")
            and response.status == 200
        )

    with first.expect_response(loaded), second.expect_response(loaded):
        held.continue_()
    for page in (first, second):
        page.get_by_text("No repositories connected to this project").wait_for()
    latest = refresh_cookie(first)
    reject_replay(first, original)
    first.context.add_cookies([latest])
    with second.expect_response("**/api/v1/auth/logout") as logout:
        button(second, "Sign out").click()
    assert logout.value.status == 204
    assert_signed_out(first, second)
    reject_replay(first, latest)


def test_logout_queued_during_renewal(secure_site):
    origin, first = secure_site
    second = signed_in_tabs(origin, first)
    expire_access(refresh_cookie(second))
    held = hold_renewal(first)
    with second.expect_response("**/api/v1/auth/logout") as logout:
        button(second, "Sign out").click()
        second.wait_for_function(
            "async () => (await navigator.locks.query()).pending.some(lock => lock.name === 'securelen.auth.v1')"
        )
        held.continue_()
    assert logout.value.status == 204
    assert_signed_out(first, second)
    with first.expect_response(REFRESH) as restored:
        first.reload()
    assert restored.value.status == 401


def test_replacement_login_clears_old_workspace(secure_site):
    origin, first = secure_site
    second = first.context.new_page()
    for page in (first, second):
        page.goto(origin)
        button(page, "Create account").first.wait_for()

    register(first)
    first.get_by_label("New project name").fill("Private workspace")
    button(first, "Create project").click()
    first.get_by_text("No repositories connected to this project").wait_for()
    register(second)
    button(first, "Create account").first.wait_for(timeout=5000)
    assert first.get_by_label("Active project").count() == 0
    with second.expect_response(REFRESH) as restored:
        second.reload()
    assert restored.value.status == 200
    second.get_by_text("Create your first project").wait_for()
    assert second.get_by_text("Private workspace").count() == 0


def test_dashboard_recovery(secure_site):
    from playwright.sync_api import expect

    origin, page = secure_site
    page.route(
        REFRESH,
        lambda route: route.fulfill(
            status=429, headers={"Retry-After": "2"}, body="private gateway details"
        ),
        times=1,
    )
    page.goto(origin)
    expect(page.get_by_role("alert")).to_contain_text("Too many requests")
    expect(page.get_by_role("alert")).not_to_contain_text("private")
    retry = page.get_by_role("button", name="Retry session check")
    expect(retry).to_be_disabled()
    with page.expect_response(REFRESH) as check:
        retry.click()
    assert check.value.status == 401
    register(page)

    projects = "**/api/v1/projects?limit=100"
    page.route(projects, lambda route: route.fulfill(status=503), times=1)
    page.reload()
    page.get_by_text("Could not load projects.").wait_for()
    button(page, "Settings").click()
    draft = page.get_by_label("Display name")
    draft.fill("My unsaved edit")
    with page.expect_response(projects) as listing:
        button(page, "Retry projects").click()
    assert listing.value.status == 200
    expect(draft).to_have_value("My unsaved edit")
    profile = "**/api/v1/users/me"
    page.route(profile, lambda route: route.abort(), times=1)
    button(page, "Save profile").click()
    expect(button(page, "Save profile")).to_be_disabled()
    with page.expect_response(profile) as saved:
        button(page, "Check saved profile").click()
    assert saved.value.request.method == "GET"
    page.get_by_text("Saved display name is “Local reviewer”.").wait_for()
    expect(draft).to_have_value("My unsaved edit")
    expect(button(page, "Save profile")).to_be_enabled()
    button(page, "Overview").click()
    name = page.get_by_label("New project name")
    name.fill("Recovery project")

    # Simulate a lost response only after the real API has committed the write.
    page.evaluate("""() => {
        const send = window.fetch;
        window.created = [];
        window.fetch = async (path, options) => {
            const response = await send(path, options);
            if (path.endsWith('/api/v1/projects') && options?.method === 'POST') {
                window.created.push(response.status);
                throw new TypeError('connection interrupted');
            }
            return response;
        };
    }""")
    create = button(page, "Create project")
    create.click()
    expect(page.get_by_role("alert")).to_contain_text("The change may have been saved")
    expect(name).to_have_value("Recovery project")
    expect(create).to_be_disabled()
    with page.expect_response(projects) as checked:
        button(page, "Check projects").click()
    page.get_by_text("No repositories connected to this project").wait_for()
    assert [item["name"] for item in checked.value.json()["items"]] == [
        "Recovery project"
    ]
    assert page.evaluate("window.created") == [201]
    refresh_cookie(page)
