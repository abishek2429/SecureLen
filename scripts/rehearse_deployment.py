"""Exercise the local Compose stack using disposable data and prebuilt images."""

import argparse
import json
import os
import re
import secrets
import subprocess
import time
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
HOST = "securelen.example.org"
QUEUES = ("internal", "repositories", "baseline", "red", "blue")
# Keep the published listener on a random loopback port. Never use operator data.
OVERRIDE = """services:
  api: &backend
    image: securelen-production-backend:local
  bootstrap: *backend
  migrate: *backend
  worker-internal: *backend
  worker-repositories: *backend
  worker-baseline: *backend
  worker-red: *backend
  worker-blue: *backend
  beat: *backend
  frontend:
    image: securelen-production-frontend:latest
    ports: !override ["127.0.0.1::8080"]
"""
UP = ("up", "--no-build", "--pull", "never", "--wait", "--wait-timeout", "300")


def require(ok, detail):
    if not ok:
        raise RuntimeError(detail)


def wait_for(check, detail, seconds=60):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if check():
            return
        time.sleep(1)
    raise RuntimeError(detail)


class Stack:
    def __init__(self, directory):
        self.name = "securelen-rehearsal-" + secrets.token_hex(10)
        override = Path(directory) / "local.yaml"
        override.write_text(OVERRIDE)
        self.args = [
            "docker",
            "--context",
            "default",
            "compose",
            "--env-file",
            os.devnull,
            "-p",
            self.name,
            "-f",
            "compose.production.yaml",
            "-f",
            str(override),
        ]
        # No shell interpolation, application settings, profiles or .env inheritance.
        self.env = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "XDG_RUNTIME_DIR")
            if key in os.environ
        }
        self.env.update(
            ALLOWED_HOSTS=json.dumps([HOST]),
            ORIGINS=json.dumps(["https://" + HOST]),
            POSTGRES_ADMIN_PASSWORD=secrets.token_hex(32),
            POSTGRES_MIGRATION_PASSWORD=secrets.token_hex(32),
            POSTGRES_PASSWORD=secrets.token_hex(32),
            REDIS_PASSWORD=secrets.token_hex(32),
        )

    def run(self, *args, program=""):
        # Compose output and logs may contain credentials. Report the step only.
        result = subprocess.run(
            [*self.args, *args],
            cwd=ROOT,
            env=self.env,
            capture_output=True,
            text=True,
            input=program,
            timeout=360,
            check=False,
        )
        require(result.returncode == 0, f"Compose {' '.join(args)} failed")
        if args[0] == "logs":
            return result.stdout + result.stderr
        return result.stdout.strip()

    def validate(self):
        cfg = json.loads(self.run("--profile", "setup", "config", "--format", "json"))
        require(cfg["name"] == self.name, "Unexpected project")
        for kind in ("volumes", "networks"):
            for key, spec in cfg[kind].items():
                require(
                    spec["name"] == f"{self.name}_{key}"
                    and not spec.get("external")
                    and not spec.get("driver_opts"),
                    "Expected disposable Compose resources",
                )
        for name, service in cfg["services"].items():
            for mount in service.get("volumes", []):
                require(
                    mount["type"] == "volume" and mount["source"] in cfg["volumes"],
                    "Unexpected storage mount",
                )
            if name == "frontend":
                (port,) = service["ports"]
                require(
                    port["host_ip"] == "127.0.0.1" and not port.get("published"),
                    "Expected an ephemeral loopback listener",
                )
            else:
                require(not service.get("ports"), "Unexpected published port")
            if name not in ("postgres", "redis", "frontend"):
                require(
                    service["image"] == "securelen-production-backend:local",
                    "Unexpected backend image",
                )
        require(not self.run("ps", "-aq"), "Project already exists")

    def start(self):
        self.run(*UP, "postgres", "redis")
        for job in ("bootstrap", "migrate"):
            self.run("run", "--rm", "-T", "--no-deps", "--pull", "never", job)
        print("Fresh database and migrations passed", flush=True)
        print("Starting API, workers, Beat and nginx", flush=True)
        self.run(*UP)
        address, port = self.run("port", "frontend", "8080").rsplit(":", 1)
        require(address == "127.0.0.1", "Unexpected proxy address")
        self.port = int(port)

    def request(self, path, expected, data=None, token=None, host=HOST):
        headers = {"Host": host, "X-SecureLen": "1", "Origin": "https://" + HOST}
        if token:
            headers["Authorization"] = "Bearer " + token
        if data is not None:
            headers["Content-Type"] = "application/json"
        conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(
                "POST" if data else "GET",
                path,
                json.dumps(data) if data else None,
                headers,
            )
            response = conn.getresponse()
            body = response.read()
            require(response.status == expected, f"{path} returned {response.status}")
            if path == "/":
                require(b"SecureLen" in body, "Missing dashboard")
                return
            require(response.getheader("X-Request-Id"), "Missing API request ID")
            if path.endswith("/login"):
                cookie = response.getheader("Set-Cookie", "").lower()
                require(
                    {"secure", "httponly"}
                    <= {part.strip() for part in cookie.split(";")},
                    "Unsafe cookie",
                )
            return json.loads(body)
        finally:
            conn.close()

    def project(self):
        self.request("/", 200)
        self.request("/api/v1/health/live", 400, host="unapproved.invalid")
        self.request("/api/v1/health/ready", 200)
        self.request("/api/v1/projects", 401)
        user = {"email": "rehearsal@example.org", "password": secrets.token_urlsafe(32)}
        self.request("/api/v1/auth/register", 201, dict(user, display_name="Local"))
        token = self.request("/api/v1/auth/login", 200, user)["access_token"]
        project = self.request("/api/v1/projects", 201, {"name": "Rehearsal"}, token)
        print("Proxy, readiness and authenticated write passed", flush=True)
        return project, token

    def queues(self):
        # Use the existing diagnostic. No remote control or external work is enabled.
        self.run("stop", "worker-blue")
        ids = json.loads(
            self.run("exec", "-T", "api", "python", "-", program=DIAGNOSTICS)
        )
        self.run("start", "worker-blue")
        print(
            "Confirmed pending diagnostic. Checking delivery on each worker", flush=True
        )
        for name in QUEUES:
            wait_for(
                lambda name=name: (
                    f"securelen.diagnostic[{ids[name]}] succeeded"
                    in self.run("logs", "--no-color", "worker-" + name)
                ),
                f"No successful diagnostic on worker-{name}",
            )
        wait_for(
            lambda: "Sending due task github-pushes" in self.run("logs", "beat"),
            "Beat did not publish the scheduled dispatcher",
        )
        wait_for(
            lambda: re.search(
                r"securelen\.github\.dispatch\[.*?\] succeeded",
                self.run("logs", "worker-internal"),
            ),
            "No successful scheduled dispatch",
        )
        print("Five queues, worker recovery and scheduled dispatch passed", flush=True)

    def recover(self, project, token):
        self.run("stop", "postgres")
        self.request("/api/v1/health/live", 200)
        self.request("/api/v1/health/ready", 503)
        self.run(*UP, "postgres")
        self.request("/api/v1/health/ready", 200)
        actual = self.request("/api/v1/projects/" + project["id"], 200, token=token)
        require(actual == project, "Project changed after recovery")
        self.run(*UP)
        logs = self.run("logs", "--no-color")
        for key, secret in self.env.items():
            if key.endswith("PASSWORD"):
                require(secret not in logs, "Credential appeared in service logs")
        print("Database outage, recovery and project persistence passed", flush=True)


DIAGNOSTICS = f"""
import json
from app.infrastructure import store
from app.worker import worker

ids = {{}}
for name in {QUEUES!r}:
    ids[name] = worker.send_task(
        "securelen.diagnostic", queue="securelen." + name, retry=False
    ).id
if store().llen("securelen.blue") != 1:
    raise RuntimeError("Expected one pending task during the worker outage")
print(json.dumps(ids))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Validate configuration only"
    )
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        stack = Stack(directory)
        stack.validate()
        print(f"Validated {stack.name}", flush=True)
        if args.check:
            return
        try:
            stack.start()
            project, token = stack.project()
            stack.queues()
            stack.recover(project, token)
        finally:
            stack.run("--profile", "setup", "down", "--volumes", "--timeout", "15")
            print("Disposed rehearsal containers, networks and volumes", flush=True)


if __name__ == "__main__":
    main()
