"""Opt-in CLI compatibility checks. Only generated, inert fixtures enter the image."""

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path
from uuid import uuid4

import pytest

from app.scanners.adapter import Adapter
from app.scanners.contracts import GITLEAKS, OSV, SEMGREP, TOOLS, Output, Plan, State

ARTIFACTS = os.getenv("SECURELEN_TEST_SCANNER_ARTIFACTS")
pytestmark = pytest.mark.skipif(
    not ARTIFACTS, reason="Requires verified lab artifacts and rootless Docker"
)
BASE = "debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"
CERT = "22b557a27055b33606b6559f37703928d3e4ad79f110b407d04986e1843543d1"
RULE = b"""rules:
  - id: fixture-marker
    message: Fixture only
    severity: INFO
    languages: [python]
    pattern: securelen_marker()
"""
CONFIG = b"""title = "Fixture"
[[rules]]
id = "fixture-marker"
description = "Fixture only"
regex = 'SECURELEN_TEST_MARKER'
"""
ADVISORY = json.dumps(
    {
        "id": "SECURELEN-TEST-1",
        "modified": "2020-01-01T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "securelen-demo"},
                "versions": ["1.0.0"],
            }
        ],
    }
).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def artifact(name, expected):
    data = (Path(ARTIFACTS) / name).read_bytes()
    if digest(data) != expected:
        pytest.fail("Unexpected artifact digest for " + name)
    return data


def write(path, data, mode=0o444):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def stage(root):
    lab = root / "lab"
    write(
        root / "Dockerfile",
        f"FROM {BASE}\nCOPY cert /etc/ssl/certs/ca-certificates.crt\nCOPY lab /lab\n".encode(),
    )
    write(root / "cert", artifact("ISRG_Root_X1.crt", CERT))
    with zipfile.ZipFile(io.BytesIO(artifact("semgrep.whl", SEMGREP.sha256))) as wheel:
        for name in wheel.namelist():
            if name.endswith("/semgrep/bin/semgrep-core"):
                write(lab / "osemgrep", wheel.read(name), 0o555)
            elif "/semgrep/bin/libs/" in name and Path(name).name.startswith("lib"):
                write(lab / "libs" / Path(name).name, wheel.read(name), 0o555)
    with tarfile.open(
        fileobj=io.BytesIO(artifact("gitleaks.tar.gz", GITLEAKS.sha256))
    ) as archive:
        write(lab / "gitleaks", archive.extractfile("gitleaks").read(), 0o555)
    write(lab / "osv-scanner", artifact("osv-scanner", OSV.sha256), 0o555)
    write(lab / "check.yml", RULE)
    write(lab / "check.toml", CONFIG)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as db:
        db.writestr(zipfile.ZipInfo("SECURELEN-TEST-1.json"), ADVISORY)
    write(lab / "db/osv-scalibr/PyPI/all.zip", buf.getvalue())
    plans = {}
    for case in ("match", "clean"):
        marker = case == "match"
        for tool, filename, contents, policy in [
            (
                SEMGREP,
                "demo.py",
                b"securelen_marker()\n" if marker else b"pass\n",
                RULE,
            ),
            (
                GITLEAKS,
                "example.txt",
                b"SECURELEN_TEST_MARKER\n" if marker else b"sample\n",
                CONFIG,
            ),
            (
                OSV,
                "requirements.txt",
                b"securelen-demo==1.0.0\n" if marker else b"securelen-demo==2.0.0\n",
                ADVISORY,
            ),
        ]:
            path = f"{case}/{tool.name}/{filename}"
            write(lab / path, contents)
            detector = "SECURELEN-TEST-1" if tool == OSV else "fixture-marker"
            plans[tool, case] = Plan(
                digest(contents), digest(policy), (path,), frozenset([detector])
            )
    for path in lab.rglob("*"):
        if path.is_dir():
            path.chmod(0o755)
    lab.chmod(0o755)
    return plans


@pytest.fixture(scope="module")
def lab():
    with tempfile.TemporaryDirectory() as directory:
        return build(Path(directory))


def build(root):
    security = subprocess.check_output(
        ["docker", "info", "--format", "{{.SecurityOptions}}"], timeout=10
    )
    assert b"rootless" in security and b"seccomp" in security
    plans = stage(root)
    image = (
        subprocess.check_output(
            ["docker", "build", "--network", "none", "-q", str(root)], timeout=120
        )
        .decode()
        .strip()
    )
    assert re.fullmatch("sha256:[0-9a-f]{64}", image)
    return image, plans


def run(image, tool, args):
    name = "securelen-test-" + uuid4().hex
    # No shell interpolation. The static wrapper applies per-process address
    # space and file limits before emitting at most one bounded report.
    wrapper = """ulimit -v 6291456
    rc=0
    "$@" >/tmp/report 2>/dev/null || rc=$?
    cat /tmp/report
    exit "$rc"
    """
    command = [
        "docker",
        "run",
        "--rm",
        "--pull=never",
        "--name",
        name,
        "--log-driver=none",
        "--network=none",
        "--read-only",
        "--user=65534:65534",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--ulimit=nproc=64",
        "--ulimit=cpu=15",
        "--ulimit=fsize=1048576",
        "--tmpfs=/tmp:rw,noexec,nosuid,size=64m,nr_inodes=512",
        "--workdir=/lab",
        "--env=HOME=/tmp",
        "--env=GOMAXPROCS=1",
        "--env=GOMEMLIMIT=256MiB",
        "--env=SEMGREP_SEND_METRICS=off",
        "--env=OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/lab/db",
        image,
        "/bin/sh",
        "-ec",
        wrapper,
        "sh",
        *args,
    ]
    try:
        p = subprocess.run(
            command,
            check=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=tool.timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], timeout=10, check=True)
        raise TimeoutError from None
    return Output(p.returncode, p.stdout)


class FixtureRunner:
    def __init__(self, lab, tool, case):
        self.image, plans = lab
        self.key = (tool, uuid4())
        self.scope = plans[tool, case]

    def plan(self, tool, job_ref):
        return self.scope if self.key == (tool, job_ref) else None

    def probe(self, tool):
        args = {
            SEMGREP: ["./osemgrep", "--experimental", "--version"],
            GITLEAKS: ["./gitleaks", "version"],
            OSV: ["./osv-scanner", "--version"],
        }
        out = run(self.image, tool, args[tool])
        if out.code or not out.body:
            return None
        return out.body.decode().splitlines()[0].removeprefix(
            "osv-scanner version: "
        ).strip(), tool.sha256

    def execute(self, tool, job_ref):
        assert self.key == (tool, job_ref)
        path = self.scope.files[0]
        directory = str(Path(path).parent)
        args = {
            SEMGREP: [
                "./osemgrep",
                "scan",
                "--experimental",
                "--config",
                "check.yml",
                "--metrics",
                "off",
                "--json",
                "--no-git-ignore",
                "--jobs",
                "1",
                path,
            ],
            GITLEAKS: [
                "./gitleaks",
                "dir",
                "--no-banner",
                "--config",
                "check.toml",
                "--redact=100",
                "--report-format",
                "json",
                "--report-path",
                "/dev/stdout",
                directory,
            ],
            OSV: [
                "./osv-scanner",
                "scan",
                "source",
                "--offline",
                "--format",
                "json",
                "--all-packages",
                directory,
            ],
        }
        return run(self.image, tool, args[tool])


@pytest.mark.parametrize("case", ["match", "clean"])
@pytest.mark.parametrize("tool", TOOLS, ids=lambda t: t.name)
def test_cli(lab, tool, case):
    runner = FixtureRunner(lab, tool, case)
    result = Adapter(tool, runner).collect(job_ref=runner.key[1])
    assert result.state == (State.PARTIAL if tool == GITLEAKS else State.COMPLETED), (
        result
    )
    assert len(result.observations) == int(case == "match")
    assert result.confirmed == (() if tool == GITLEAKS else runner.scope.files)
    assert "SECURELEN_TEST_MARKER" not in repr(result)
