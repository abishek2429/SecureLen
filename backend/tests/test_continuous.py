"""Signed synthetic deliveries and redacted fixture reports only."""

import json
from datetime import timedelta
from uuid import UUID, uuid4

import pytest
import test_assessments as reports
from sqlalchemy import select
from test_assessments import queued as queued  # noqa: PLC0414
from test_github import integration
from test_impact import modules as modules  # noqa: PLC0414
from test_impact import publish
from test_storage import commit
from test_sync import config as config  # noqa: PLC0414
from test_sync import fake as fake  # noqa: PLC0414
from test_sync import latest
from test_sync import remote as remote  # noqa: PLC0414
from test_sync import setup as setup  # noqa: PLC0414
from test_webhooks import URL, tick
from test_webhooks import push as push  # noqa: PLC0414

from app.assessments import service
from app.database import session
from app.graph import service as graphs
from app.models import Scan, ScanTarget, Vulnerability, VulnerabilityOccurrence
from app.sync import engine

pytestmark = [pytest.mark.anyio, integration]


@pytest.fixture
async def active(modules, push, queued, monkeypatch):
    monkeypatch.setenv("ASSESSMENT_CONTINUOUS", "true")
    publish(queued)
    return queued


async def delivery(client, push, remote, fake, url, value=1):
    reports.DATA["core.py"] = f"import shared\nx = {value}\n".encode()
    (remote / "core.py").write_bytes(reports.DATA["core.py"])
    fake.sha = commit(remote)
    signed = push()
    for _ in range(2):
        assert (await client.post(URL, **signed)).status_code == 202
    tick()
    job = await latest(client, url)
    assert job["trigger"] == "PUSH"
    engine.run(job["id"], "FETCH")
    tick()
    assert (await latest(client, url))["status"] == "COMPLETED"
    return (await client.get(url + "/scans")).json()


def packet(row, previous=None):
    data = reports.packet(row)
    body = data["reports"]["semgrep"]
    doc = json.loads(body["body"])
    paths = {path for path in reports.DATA if path.endswith(".py")}
    if previous:
        data["baseline_scan"] = previous["id"]
        selected = {"core.py", "shared.py", "consumer.py", "demo.py"}
        hashes = data["reports"]["gitleaks"]["reviewed_hashes"]
        data["carried_hashes"] = {p: hashes[p] for p in paths - selected}
        paths = selected
    doc["paths"]["scanned"] = sorted(paths)
    doc["results"] = []
    body["body"] = json.dumps(doc)
    return data


async def status(client, row):
    return (await client.get(reports.endpoint(row))).json()


async def test_two_pushes_preserve_history(active, client, push, remote, fake):
    url, initial, key, inbox = active
    previous = initial
    for n in (1, 2):
        rows = await delivery(client, push, remote, fake, url, n)
        assert len(rows) == n + 1
        row = rows[0]
        assert row["trigger"] == "PUSH" and row["status"] == "QUEUED"
        assert row["coverage_details"]["baseline_scan"] == previous["id"]
        assert (await client.post(url + "/scans", json={})).status_code == 409
        graphs.prepare(UUID(initial["branch_id"]))
        reports.submit(row, key, inbox, packet(row, previous))
        service.poll()
        result = await status(client, row)
        assert result["coverage"] == "COMPLETE", result
        assert result["scan_type"] == "INCREMENTAL"
        assert result["base_commit_id"] == previous["commit_id"]
        assert reports.baseline(initial) == UUID(row["id"])
        detail = result["coverage_details"]
        assert detail["ancestry"] == "LINEAR" and detail["changes"] == 1
        assert "receipt" not in detail
        assert (await client.get(reports.endpoint(row) + "/evidence")).json()[
            "state"
        ] == "CURRENT"
        assert detail["tools"]["semgrep"]["confirmed"] == 4
        assert detail["tools"]["semgrep"]["carried"] == 16
        assert detail["tools"]["gitleaks"]["confirmed"] == 21
        assert detail["tools"]["osv-scanner"]["confirmed"] == 1
        assert "impact" not in detail and "carried" not in detail
        assert (await client.get(reports.endpoint(row) + "/findings")).json() == []
        with session() as db:
            branch = UUID(row["branch_id"])
            finding = db.scalars(
                select(Vulnerability).where(Vulnerability.branch_id == branch)
            ).one()
            assert (
                finding.last_scan_id == UUID(initial["id"]) and finding.status == "OPEN"
            )
            assert (
                len(
                    db.scalars(
                        select(VulnerabilityOccurrence).where(
                            VulnerabilityOccurrence.branch_id == branch
                        )
                    ).all()
                )
                == 1
            )
            scan = db.get(Scan, UUID(row["id"]))
            assert scan.coverage_details["full_review"] == initial["id"]
            assert set(
                db.scalars(
                    select(ScanTarget.reason).where(ScanTarget.scan_id == scan.id)
                )
            ) == {"DIRECT", "DEPENDENCY", "CONFIGURATION", "FULL_FALLBACK"}
        previous = row


@pytest.mark.parametrize(
    "case",
    [
        "missing_receipt",
        "missing_graph",
        "hash",
        "selection",
        "detectors",
        "wrong_base",
        "partial",
        "expired",
    ],
)
async def test_carry_fences(active, client, push, remote, fake, case):
    url, initial, key, inbox = active
    row = (await delivery(client, push, remote, fake, url))[0]
    if case != "missing_graph":
        graphs.prepare(UUID(row["branch_id"]))
    data = packet(row, initial)
    if case == "missing_receipt":
        with session() as db, db.begin():
            old = db.get(Scan, UUID(initial["id"]))
            old.coverage_details = {
                k: v for k, v in old.coverage_details.items() if k != "receipt"
            }
    if case == "hash":
        data["carried_hashes"]["other0.py"] = "0" * 64
    if case == "selection":
        data["carried_hashes"]["consumer.py"] = data["reports"]["gitleaks"][
            "reviewed_hashes"
        ]["consumer.py"]
    if case == "detectors":
        data["reports"]["semgrep"]["detectors"] = ["different"]
    if case == "wrong_base":
        data["baseline_scan"] = str(uuid4())
    if case == "partial":
        data["reports"]["gitleaks"]["reviewed_hashes"] = {}
    if case == "expired":
        age(initial)
    reports.submit(row, key, inbox, data)
    service.poll()
    result = await status(client, row)
    assert reports.baseline(initial) == UUID(initial["id"])
    if case == "partial":
        assert result["coverage"] == "PARTIAL"
    elif case == "wrong_base":
        assert result["failure"] == "invalid_evidence"
    else:
        assert result["failure"] == "full_review_required", result
        assert result["coverage_details"]["fallback"]
        replacement = (await client.get(url + "/scans")).json()[0]
        assert replacement["trigger"] == "FULL_FALLBACK"
        reports.submit(replacement, key, inbox, packet(replacement))
        service.poll()
        assert reports.baseline(initial) == UUID(replacement["id"])


async def test_supersession_and_full_packet(active, client, push, remote, fake):
    url, initial, key, inbox = active
    old = (await delivery(client, push, remote, fake, url))[0]
    current = (await delivery(client, push, remote, fake, url, 2))[0]
    reports.submit(current, key, inbox, packet(current))
    service.poll()
    assert (await status(client, old))["status"] == "CANCELLED"
    assert reports.baseline(initial) == UUID(initial["id"])
    service.poll()
    result = await status(client, current)
    assert result["scan_type"] == "FULL"
    assert "current_graph_missing" in result["coverage_details"]["fallback"]
    assert reports.baseline(initial) == UUID(current["id"])


def age(row):
    with session() as db, db.begin():
        scan = db.get(Scan, UUID(row["id"]))
        scan.started_at -= timedelta(days=8)
        scan.completed_at -= timedelta(days=8)


async def test_periodic_refresh_and_disable(active, client, monkeypatch):
    from app.worker import create_worker

    url, initial, _, _ = active
    service.refresh_due()
    assert len((await client.get(url + "/scans")).json()) == 1
    age(initial)
    with create_worker() as worker:
        entry = worker.conf.beat_schedule["assessment-refresh"]
        assert entry["options"]["queue"] == "securelen.baseline"
        for _ in range(2):
            worker.tasks[entry["task"]].apply(throw=True)
    rows = (await client.get(url + "/scans")).json()
    assert len(rows) == 2 and rows[0]["trigger"] == "PERIODIC"
    monkeypatch.setenv("ASSESSMENT_CONTINUOUS", "false")
    service.poll()
    assert (await status(client, rows[0]))["status"] == "CANCELLED"
    assert reports.baseline(initial) == UUID(initial["id"])
    with create_worker() as worker:
        assert "assessment-refresh" not in worker.conf.beat_schedule


async def test_disabled_push_and_unsupported_extensions(
    modules, push, queued, client, remote, fake, monkeypatch
):
    from app.assessments.evidence import limitations

    monkeypatch.setenv("ASSESSMENT_CONTINUOUS", "false")
    publish(queued)
    url, initial, _, _ = queued
    rows = await delivery(client, push, remote, fake, url)
    assert len(rows) == 1 and rows[0]["id"] == initial["id"]
    info = {"limited": False, "features": {}, "files": 1}
    for path in ("demo.mts", "demo.cts"):
        assert limitations(info, {path}) == ["unsupported_source_type"]
