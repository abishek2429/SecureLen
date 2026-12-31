"""Opt-in local Chromium journey. Only GitHub and external reports are simulated."""

import json
import os
import re
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import UUID

import httpx
import pytest
import test_assessments as reports
import test_continuous as continuous
import test_impact as impact
import test_webhooks as hooks
import uvicorn
from celery.contrib.testing.worker import start_worker
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select
from test_github import config as config  # noqa: PLC0414 - pytest fixture
from test_github import fake as fake  # noqa: PLC0414 - pytest fixture
from test_github import integration
from test_impact import modules as modules  # noqa: PLC0414 - pytest fixture
from test_storage import commit
from test_storage import remote as remote  # noqa: PLC0414 - pytest fixture

from app.assessments import service
from app.assessments.routes import ScanView
from app.database import session
from app.github import routes
from app.github.config import PREFIX
from app.graph import service as graphs
from app.main import create_app
from app.models import Scan, User, VulnerabilityOccurrence
from app.red_team import service as reviews
from app.red_team.contracts import ReviewRequest
from app.sync import engine

pytestmark = [
    integration,
    pytest.mark.skipif(
        os.getenv("SECURELEN_TEST_BROWSER") != "1", reason="Opt-in Chromium journey"
    ),
]


@pytest.fixture
def dashboard(services, config, fake, tmp_path, monkeypatch):
    """Build into temporary storage and serve only on an OS-assigned loopback port."""
    site = tmp_path / "site"
    subprocess.run(
        ["node", "node_modules/vite/bin/vite.js", "build", "--outDir", str(site)],
        cwd=Path(__file__).resolve().parents[2] / "frontend",
        env={**os.environ, "VITE_API_BASE": "/api/v1"},
        check=True,
        timeout=90,
    )
    monkeypatch.setenv("SYNC_ROOT", str(tmp_path / "private"))
    monkeypatch.setenv("ASSESSMENT_CONTINUOUS", "true")
    monkeypatch.setenv("AI_REMEDIATION_ENABLED", "false")
    monkeypatch.setenv("RED_TEAM_ENABLED", "true")
    monkeypatch.setenv("RED_TEAM_POLICY_DIGEST", "c" * 64)
    monkeypatch.setattr(engine, "configuration", routes.configuration)
    monkeypatch.setattr(engine, "GitHub", routes.GitHub)
    fake.name = "repo"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        monkeypatch.setenv("ORIGINS", json.dumps([origin]))
        monkeypatch.setenv("ALLOWED_HOSTS", json.dumps(["127.0.0.1"]))
        config.cfg.callback_url = origin + PREFIX + "/callback"
        config.cfg.frontend_redirect_url = origin + "/"
        app = create_app()
        app.mount("/", StaticFiles(directory=site, html=True))
        server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_config=None))
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                assert thread.is_alive() and time.monotonic() < deadline, (
                    "API startup failed"
                )
                time.sleep(0.05)
            yield origin
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            assert not thread.is_alive()


@pytest.fixture
def page(dashboard, config):
    from playwright.sync_api import sync_playwright

    errors = []

    def intercept(route):
        url = urlsplit(route.request.url)
        if f"{url.scheme}://{url.netloc}" == dashboard:
            return route.continue_()
        if (url.scheme, url.netloc, url.path) == (
            "https",
            "github.com",
            "/login/oauth/authorize",
        ):
            params = parse_qs(url.query)
            assert params["redirect_uri"] == [config.cfg.callback_url]
            assert params["code_challenge_method"] == ["S256"]
            query = urlencode(
                {"state": params["state"][0], "code": secrets.token_hex(16)}
            )
            return route.fulfill(
                status=302, headers={"Location": config.cfg.callback_url + "?" + query}
            )
        errors.append("unexpected external request")
        route.abort()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.getenv("SECURELEN_CHROMIUM")
        )
        try:
            tab = browser.new_page(service_workers="block")
            tab.set_default_timeout(12000)
            tab.on("pageerror", lambda _: errors.append("uncaught browser error"))
            tab.route("**/*", intercept)
            with tab.expect_response("**/api/v1/auth/refresh"):
                tab.goto(dashboard)
            yield tab
            assert not errors
        finally:
            browser.close()


def viewport(page, width):
    page.set_viewport_size({"width": width, "height": 820})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def button(page, label):
    return page.get_by_role("button", name=label, exact=True)


def register(page):
    from playwright.sync_api import expect

    viewport(page, 360)
    button(page, "Create account").click()
    expect(page.get_by_role("heading", name="Create your account")).to_be_focused()
    button(page, "Show password").click()
    expect(page.locator("#auth-password")).to_have_attribute("type", "text")
    button(page, "Hide password").click()
    expect(page.locator("#auth-password")).to_have_attribute("type", "password")
    page.locator("#auth-name").fill("Local reviewer")
    page.locator("#auth-email").fill(secrets.token_hex(8) + "@example.org")
    page.locator("#auth-password").fill(secrets.token_urlsafe(24))
    submit = page.locator('button[type="submit"]')
    submit.click()
    page.get_by_text("Account created. Sign in to continue.").wait_for()
    submit.click()
    page.get_by_label("New project name").wait_for()
    menu = button(page, "Workspace menu")
    menu.press("Enter")
    expect(menu).to_have_attribute("aria-expanded", "true")
    page.keyboard.press("Escape")
    expect(menu).to_be_focused()
    expect(menu).to_have_attribute("aria-expanded", "false")
    viewport(page, 1280)


def connect(page):
    from playwright.sync_api import expect

    page.get_by_label("New project name").fill("Fixture review")
    button(page, "Create project").click()
    page.get_by_text("No repositories connected to this project").wait_for()
    button(page, "Settings").click()
    page.get_by_label("Display name").fill("Project reviewer")
    button(page, "Save profile").click()
    page.get_by_text("Profile updated.").wait_for()
    with page.expect_response("**/api/v1/integrations/github/callback**") as callback:
        button(page, "Connect GitHub").click()
    assert callback.value.status == 303
    page.get_by_text("No repositories connected to this project").wait_for()
    button(page, "Settings").click()
    viewport(page, 360)
    page.get_by_label("GitHub installation").select_option("11")
    page.get_by_role("combobox", name="Repository", exact=True).select_option("21")
    branch = page.get_by_label("Monitoring branch")
    expect(branch).to_have_value("main")
    connect_button = button(page, "Connect repository")
    expect(connect_button).to_be_disabled()
    check = page.get_by_role("checkbox")
    check.check()
    branch.fill("other")
    expect(check).not_to_be_checked()
    expect(connect_button).to_be_disabled()
    branch.fill("main")
    check.check()
    connect_button.click()
    page.get_by_text("Latest synchronization · QUEUED").wait_for()
    viewport(page, 360)
    viewport(page, 1280)
    expect(button(page, "Request full review")).to_be_disabled()
    expect(page.get_by_label("Active repository")).to_contain_text("org/repo")


def pending_scan():
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        with session() as db:
            scan = db.scalars(select(Scan).where(Scan.status == "QUEUED")).one_or_none()
            if scan:
                return ScanView.model_validate(scan, from_attributes=True).model_dump(
                    mode="json"
                )
        time.sleep(0.1)
    pytest.fail("Repository worker did not schedule an assessment")


def review_history(page, sha, kind):
    from playwright.sync_api import expect

    button(page, "Overview").click()
    button(page, "Refresh status").click()
    expect(button(page, "Refresh status")).to_be_enabled()
    page.get_by_text("Latest synchronization · COMPLETED").wait_for()
    button(page, "Commits & Scans").click()
    page.get_by_text(sha[:10], exact=True).wait_for()
    row = page.get_by_role("listitem").filter(has_text=kind)
    expect(row).to_contain_text("COMPLETED")
    expect(row.get_by_text("COMPLETE", exact=True)).to_be_visible()


def retest(page, scan_id, outcome, status):
    from playwright.sync_api import expect

    page.get_by_label("Verification scan").select_option(scan_id)
    page.get_by_label("Remediation to verify").select_option(index=1)
    page.get_by_label("Resolve finding if verified fixed").check()
    button(page, "Run scoped retest").click()
    drawer = page.get_by_role("region", name="Finding details for synthetic-review")
    expect(button(page, "Run scoped retest")).to_be_enabled()
    expect(drawer.get_by_text(outcome, exact=True)).to_be_visible()
    row = page.get_by_role("row").filter(has=button(page, "Inspect"))
    expect(row.get_by_text(status, exact=True)).to_be_visible()


def pending_approval():
    # The dashboard handles decisions. A requester submits the review separately.
    with session() as db:
        owner = db.scalars(select(User)).one()
        occurrence = db.scalars(select(VulnerabilityOccurrence)).one()
        reviews.request(
            db,
            owner,
            ReviewRequest(
                vulnerability_id=occurrence.vulnerability_id,
                occurrence_id=occurrence.id,
                action="EVIDENCE_REVIEW",
                scope={"paths": ["demo.py"]},
                policy_digest="c" * 64,
                justification="Check the fixture observation.",
            ),
        )


def download_json(page, name, fake):
    with page.expect_download() as download:
        button(page, name).click()
    raw = download.value.path().read_text()
    assert reports.CANARY not in raw and fake.secret not in raw
    return json.loads(raw)


def test_dashboard_journey(
    page, dashboard, modules, fake, config, services, remote, monkeypatch, tmp_path
):
    from playwright.sync_api import expect

    from app.worker import create_worker

    signed = hooks.signed_push(fake, monkeypatch, config, services)
    key, inbox = reports.evidence_files(tmp_path, monkeypatch, remote, fake)
    register(page)
    connect(page)
    with (
        create_worker() as worker,
        start_worker(
            worker,
            perform_ping_check=False,
            queues=["securelen.repositories"],
            pool="solo",
            shutdown_timeout=15,
        ),
    ):
        initial = pending_scan()
        graphs.prepare(UUID(initial["branch_id"]))
        repo = "/api/v1/repositories/" + initial["repository_id"]
        impact.publish((repo, initial, key, inbox))
        pending_approval()
        review_history(page, fake.sha, "FULL")
        button(page, "Red Team").click()
        page.get_by_text("PENDING_APPROVAL", exact=True).wait_for()
        button(page, "Deny").click()
        page.get_by_text("DENIED", exact=True).wait_for()
        button(page, "Dependencies").click()
        page.get_by_label("Filter dependency edges by path").fill("consumer.py")
        expect(page.get_by_role("cell", name="core.py")).to_be_visible()
        viewport(page, 360)
        button(page, "Workspace menu").click()
        button(page, "Findings").click()
        expect(page.get_by_role("main")).to_be_focused()
        query = page.get_by_label("Filter findings")
        query.fill("no-such-category")
        expect(button(page, "Inspect")).to_have_count(0)
        button(page, "Clear filter").click()
        viewport(page, 360)
        button(page, "Inspect").press("Enter")
        details = page.get_by_role(
            "region", name="Finding details for synthetic-review"
        )
        expect(details).to_be_focused()
        viewport(page, 360)
        page.keyboard.press("Escape")
        expect(button(page, "Inspect")).to_be_focused()
        viewport(page, 1280)
        button(page, "Inspect").click()
        page.get_by_text("No AI used").wait_for()
        page.get_by_label("Remediation description").fill("Review synthetic marker")
        button(page, "Save remediation").click()
        retest(page, initial["id"], "STILL_PRESENT", "OPEN")
        button(page, "Close").click()

        reports.DATA["core.py"] = b"import shared\nx = 1\n"
        (remote / "core.py").write_bytes(reports.DATA["core.py"])
        fake.sha = commit(remote)
        delivery = signed()
        for _ in range(2):
            response = httpx.post(dashboard + hooks.URL, **delivery, trust_env=False)
            assert response.status_code == 202
        hooks.tick()
        target = pending_scan()
        hooks.tick()
        graphs.prepare(UUID(target["branch_id"]))
        reports.submit(target, key, inbox, continuous.packet(target, initial))
        service.poll()
        assert reports.baseline(target) == UUID(target["id"])
        review_history(page, fake.sha, "INCREMENTAL")

    page.reload()
    page.get_by_text("Latest synchronization · COMPLETED").wait_for()
    button(page, "Findings").click()
    button(page, "Inspect").click()
    retest(page, initial["id"], "INCONCLUSIVE", "OPEN")
    page.get_by_label("Verification scan").select_option(target["id"])
    expect(page.get_by_text("INCONCLUSIVE", exact=True)).to_have_count(0)
    retest(page, target["id"], "VERIFIED_FIXED", "RESOLVED")
    page.get_by_label("Remediation to verify").select_option(index=0)
    expect(page.get_by_text("VERIFIED_FIXED", exact=True)).to_have_count(0)
    button(page, "Report").click()
    expect(button(page, "Export DefectDojo JSON")).to_have_accessible_description(
        re.compile("Semgrep.*main")
    )
    viewport(page, 360)
    viewport(page, 1280)
    report = download_json(page, "Download JSON report", fake)
    assert report["red_team_reviews"]["DENIED"] == 1
    assert report["remediations"]["VERIFIED"] == 1
    assert report["branches"][0]["baseline_scan_id"] == target["id"]
    assert report["comparison"]["full"]["total"] == 1
    assert report["comparison"]["incremental"]["total"] == 1
    assert report["comparison"]["incremental"]["carried_units"] == 16
    assert report["findings"]["by_status"]["RESOLVED"] == 1
    export = download_json(page, "Export DefectDojo JSON", fake)
    assert export["close_old_findings"] is False
    assert len(export["findings"]) == 1 and export["findings"][0]["is_mitigated"]
    button(page, "Sign out").click()
    button(page, "Create account").first.wait_for()
    with page.expect_response("**/api/v1/auth/refresh") as refresh:
        page.reload()
    assert refresh.value.status == 401
    register(page)
    page.get_by_text("Create your first project").wait_for()
    expect(page.get_by_label("Active project")).to_have_text("No projects")
    expect(page.get_by_label("Active repository")).to_have_text("No repositories")
    button(page, "Findings").click()
    page.get_by_text("No findings recorded").wait_for()
    expect(button(page, "Inspect")).to_have_count(0)
