"""Shared local UI build, API lifecycle and browser actions."""

import os
import secrets
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import uvicorn

FRONTEND = Path(__file__).resolve().parents[2] / "frontend"


def build_dashboard(tmp_path):
    site = tmp_path / "site"
    subprocess.run(
        ["node", "node_modules/vite/bin/vite.js", "build", "--outDir", str(site)],
        cwd=FRONTEND,
        env={
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path),
            "VITE_API_BASE": "/api/v1",
        },
        check=True,
        timeout=90,
    )
    return site


@contextmanager
def serve(app, sock):
    server = uvicorn.Server(
        uvicorn.Config(app, access_log=False, log_config=None, proxy_headers=False)
    )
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
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        assert not thread.is_alive()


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
