"""Only synthetic signed report contracts and synthetic local Git histories."""

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from celery.beat import Scheduler
from celery.contrib.testing.worker import start_worker
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from helpers import account
from sqlalchemy import select
from test_github import integration
from test_storage import commit
from test_sync import config as config  # noqa: PLC0414
from test_sync import connected, latest
from test_sync import fake as fake  # noqa: PLC0414
from test_sync import remote as remote  # noqa: PLC0414
from test_sync import setup as setup  # noqa: PLC0414

from app.assessments import service
from app.database import session
from app.models import (
    RepositoryBranch,
    Scan,
    ScanTarget,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.scanners.contracts import TOOLS
from app.sync import engine

pytestmark = [pytest.mark.anyio, integration]
DATA = {"demo.py": b"pass\n", "source": b"first", "requirements.txt": b"example==1.0\n"}
CANARY = "never-store-this-marker"


def evidence_files(tmp_path, monkeypatch, remote, fake):
    key = Ed25519PrivateKey.generate()
    inbox = tmp_path / "inbox"
    inbox.mkdir(mode=0o700)
    monkeypatch.setenv(
        "ASSESSMENT_PUBLIC_KEY", key.public_key().public_bytes_raw().hex()
    )
    monkeypatch.setenv("ASSESSMENT_POLICY_DIGEST", "a" * 64)
    monkeypatch.setenv("ASSESSMENT_INBOX", str(inbox))
    for path, contents in DATA.items():
        (remote / path).write_bytes(contents)
    fake.sha = commit(remote)
    return key, inbox


@pytest.fixture
async def queued(client, setup, tmp_path, monkeypatch, remote, fake):
    key, inbox = evidence_files(tmp_path, monkeypatch, remote, fake)
    url = await connected(client, setup)
    job = await latest(client, url)
    engine.run(job["id"], "INITIAL")
    assert (await latest(client, url))["status"] == "COMPLETED"
    rows = (await client.get(url + "/scans")).json()
    assert len(rows) == 1 and rows[0]["status"] == "QUEUED", rows
    yield url, rows[0], key, inbox
    with session() as db, db.begin():
        for scan in db.scalars(select(Scan).where(Scan.review_due_at.is_not(None))):
            service.finish(db, scan, "CANCELLED", "test_teardown")


def packet(row):
    reports = {}
    marker = {
        "path": "demo.py",
        "start": {"line": 1},
        "end": {"line": 1},
        "check_id": "synthetic-review",
        "extra": {"severity": "INFO", "message": CANARY},
    }
    outputs = [
        {
            "version": TOOLS[0].version,
            "paths": {"scanned": ["demo.py"]},
            "results": [marker],
            "errors": [],
            "skipped_rules": [],
        },
        [],
        {
            "results": [
                {
                    "source": {"type": "lockfile", "path": "requirements.txt"},
                    "packages": [
                        {
                            "package": {
                                "name": "example",
                                "ecosystem": "PyPI",
                                "version": "1.0",
                            }
                        }
                    ],
                }
            ]
        },
    ]
    for tool, body in zip(TOOLS, outputs, strict=True):
        reports[tool.name] = {
            "body": json.dumps(body),
            "artifact": tool.sha256,
            "version": tool.version,
            "exit_code": 0,
            "detectors": ["synthetic-review"],
        }
    reports["gitleaks"]["verified_file_coverage"] = True
    reports["gitleaks"]["reviewed_hashes"] = {
        path: hashlib.sha256(data).hexdigest() for path, data in DATA.items()
    }
    meta = row["coverage_details"]
    return {
        "repository": row["repository_id"],
        "scan": row["id"],
        "branch": row["branch_id"],
        "commit": meta["sha"],
        "policy": meta["policy"],
        "snapshot": meta["snapshot"],
        "reports": reports,
    }


def submit(row, key, inbox, data):
    body = json.dumps(data).encode()
    path = inbox / (row["id"] + ".signed")
    path.write_bytes(key.sign(body) + body)
    path.chmod(0o600)
    return path


def baseline(row):
    with session() as db:
        return db.get(RepositoryBranch, UUID(row["branch_id"])).baseline_scan_id


def endpoint(row):
    return "/api/v1/scans/" + row["id"]


async def test_atomic_review_and_access(client, queued, caplog):
    url, row, key, inbox = queued
    assert not baseline(row)
    evidence = endpoint(row) + "/evidence"
    assert (await client.get(evidence)).json()["state"] == "PENDING"
    replies = await asyncio.gather(
        *(client.post(url + "/scans", json={}) for _ in range(2))
    )
    assert all(r.status_code == 202 and r.json()["id"] == row["id"] for r in replies)
    assert (
        await client.post(url + "/scans", json={"coverage": "COMPLETE"})
    ).status_code == 422
    submit(row, key, inbox, packet(row))
    await asyncio.gather(
        asyncio.to_thread(service.poll), asyncio.to_thread(service.poll)
    )
    result = (await client.get(endpoint(row))).json()
    assert result["coverage"] == "COMPLETE", result
    assert result["status"] == "COMPLETED"
    assert "owner" not in result["coverage_details"]
    assert "receipt" not in result["coverage_details"]
    receipt = (await client.get(evidence)).json()
    assert receipt["state"] == "CURRENT", receipt
    assert (
        receipt["packet_digest"]
        == hashlib.sha256((inbox / (row["id"] + ".signed")).read_bytes()).hexdigest()
    )
    assert len(receipt["receipt_digest"]) == 64
    assert CANARY not in str(receipt) and "synthetic-review" not in str(receipt)
    assert len(result["coverage_details"]["tools"]) == 3
    assert baseline(row) == UUID(row["id"])
    assert (await client.get(url + "/sync/status")).json()["branches"][0][
        "baseline_scan_id"
    ] == row["id"]
    assert not (await client.get(url)).json()["awaiting_initial_assessment"]
    findings = (await client.get(endpoint(row) + "/findings")).json()
    assert len(findings) == 1 and findings[0]["path"] == "demo.py"
    with session() as db:
        assert (
            len(
                db.scalars(
                    select(ScanTarget).where(ScanTarget.scan_id == UUID(row["id"]))
                ).all()
            )
            == 3
        )
        occ = db.get(VulnerabilityOccurrence, UUID(findings[0]["id"]))
        assert occ.sanitized_evidence is None
        assert db.get(Vulnerability, occ.vulnerability_id).confidence is None
    assert CANARY not in str(result) + str(findings) + caplog.text
    await account(client)
    for path in [endpoint(row), evidence, endpoint(row) + "/findings", url + "/scans"]:
        assert (await client.get(path)).status_code == 404
    assert (await client.post(url + "/scans", json={})).status_code == 404


@pytest.mark.parametrize(
    "case",
    [
        "tamper",
        "policy",
        "missing_tool",
        "partial",
        "head",
        "revoked",
        "late",
        "interrupted",
        "snapshot",
    ],
)
async def test_failure_fences(client, queued, case, fake, monkeypatch):
    _, row, key, inbox = queued
    data = packet(row)
    if case == "policy":
        data["policy"] = "0" * 64
    if case == "missing_tool":
        del data["reports"]["osv-scanner"]
    if case == "partial":
        data["reports"]["gitleaks"]["reviewed_hashes"] = {}
    if case == "head":
        fake.sha = "0" * 40
    if case == "revoked":
        fake.revoked = True
    if case == "late":
        original = engine.grant

        def race(*args):
            response = original(*args)
            with session() as db, db.begin():
                db.get(RepositoryBranch, UUID(row["branch_id"])).observed_sha = "c" * 40
            return response

        monkeypatch.setattr(engine, "grant", race)
    if case == "interrupted":
        with session() as db, db.begin():
            scan = db.get(Scan, UUID(row["id"]))
            scan.status = "RUNNING"
            scan.started_at = datetime.now(UTC) - timedelta(hours=1)
    if case == "snapshot":
        root = inbox.parent / "private" / row["repository_id"] / "snapshots" / fake.sha
        (root / "demo.py").unlink()
    path = submit(row, key, inbox, data)
    if case == "tamper":
        path.write_bytes(path.read_bytes() + b" ")
    service.poll()
    final = (await client.get(endpoint(row))).json()
    assert not baseline(row)
    assert final["coverage"] != "COMPLETE"
    assert (await client.get(endpoint(row) + "/evidence")).json()[
        "state"
    ] == "INCOMPLETE"
    if case == "partial":
        assert final["status"] == "COMPLETED" and final["coverage"] == "PARTIAL", final
    elif case in ("late", "revoked", "head"):
        assert final["status"] == "CANCELLED", final
    else:
        assert final["status"] == "FAILED", final


async def test_review_worker(client, queued):
    from app.worker import create_worker

    url, row, key, inbox = queued
    service.poll()
    assert (await client.get(endpoint(row))).json()["status"] == "QUEUED"
    with session() as db, db.begin():
        db.get(Scan, UUID(row["id"])).review_due_at = datetime.now(UTC)
    submit(row, key, inbox, packet(row))
    with (
        create_worker() as worker,
        start_worker(
            worker,
            perform_ping_check=False,
            queues=["securelen.baseline"],
            pool="solo",
            shutdown_timeout=10,
        ),
    ):
        scheduler = Scheduler(app=worker)
        scheduler.schedule["full-reviews"].last_run_at -= timedelta(seconds=11)
        assert scheduler.tick() == 0
        scheduler.close()
        for _ in range(60):
            if baseline(row):
                break
            await asyncio.sleep(0.1)
    assert baseline(row) == UUID(row["id"])
    repeat = (await client.post(url + "/scans", json={})).json()
    data = packet(repeat)
    del data["reports"]["semgrep"]
    submit(repeat, key, inbox, data)
    service.poll()
    assert baseline(row) == UUID(row["id"])
    assert len((await client.get(endpoint(row) + "/findings")).json()) == 1


async def test_replay_and_history(client, queued):
    url, row, key, inbox = queued
    original = submit(row, key, inbox, packet(row))
    service.poll()
    assert baseline(row) == UUID(row["id"])
    repeat = (await client.post(url + "/scans", json={})).json()
    original.rename(inbox / (repeat["id"] + ".signed"))
    service.poll()
    assert (await client.get(endpoint(repeat))).json()["failure"] == "invalid_evidence"
    assert baseline(row) == UUID(row["id"])
    current = (await client.post(url + "/scans", json={})).json()
    submit(current, key, inbox, packet(current))
    service.poll()
    assert baseline(row) == UUID(current["id"])
    one = (await client.get(endpoint(row) + "/findings")).json()[0]
    two = (await client.get(endpoint(current) + "/findings")).json()[0]
    assert one["id"] != two["id"] and one["vulnerability_id"] == two["vulnerability_id"]


async def test_rollback(client, queued, monkeypatch):
    _, row, key, inbox = queued
    submit(row, key, inbox, packet(row))
    original = service.publish

    def interrupted(*args):
        original(*args)
        args[0].flush()
        raise RuntimeError(CANARY)

    monkeypatch.setattr(service, "publish", interrupted)
    service.poll()
    assert baseline(row) is None
    assert (await client.get(endpoint(row))).json()["failure"] == "review_failed"
    assert (await client.get(endpoint(row) + "/findings")).json() == []


async def test_unsupported_dependencies_are_limited():
    from app.assessments.evidence import limitations

    inventory = {"limited": False, "features": {}, "files": 1}
    assert limitations(inventory, {"subdir/package.json"}) == [
        "unsupported_dependency_manifest"
    ]
    assert limitations(inventory, {"requirements.txt"}) == []


async def test_disabled_and_expired(client, queued, monkeypatch):
    from app.worker import create_worker

    url, row, _, _ = queued
    with session() as db, db.begin():
        db.get(Scan, UUID(row["id"])).created_at = datetime.now(UTC) - timedelta(
            hours=25
        )
    service.poll()
    assert (await client.get(endpoint(row))).json()["failure"] == "evidence_expired"
    monkeypatch.setenv("ASSESSMENT_PUBLIC_KEY", "")
    assert (await client.post(url + "/scans", json={})).status_code == 503
    with create_worker() as worker:
        assert "full-reviews" not in worker.conf.beat_schedule
    assert baseline(row) is None


async def test_receipt_required_on_all_resolution_paths(client, queued, monkeypatch):
    url, first, key, inbox = queued
    submit(first, key, inbox, packet(first))
    service.poll()
    finding = (await client.get(endpoint(first) + "/findings")).json()[0]
    vid = finding["vulnerability_id"]
    blue = f"/api/v1/blue-team/findings/{vid}"
    verify = f"/api/v1/remediation/findings/{vid}/verify"
    remediation = (
        await client.post(
            blue + "/remediations", json={"description": "Review synthetic marker."}
        )
    ).json()
    rem_url = f"/api/v1/blue-team/remediations/{remediation['id']}/verify"

    present = (
        await client.post(
            verify,
            json={
                "verification_scan_id": first["id"],
                "note": "Current finding.",
                "remediation_id": remediation["id"],
            },
        )
    ).json()
    assert present["result"] == "STILL_PRESENT", present
    assert present["remediation_verification"] == "FAILED"

    async def clean_review(detector):
        row = (await client.post(url + "/scans", json={})).json()
        data = packet(row)
        report = data["reports"]["semgrep"]
        report["detectors"] = [detector]
        report["body"] = json.dumps({**json.loads(report["body"]), "results": []})
        submit(row, key, inbox, data)
        service.poll()
        assert baseline(row) == UUID(row["id"])
        return row

    async def blocked(row, reason):
        check = {"verification_scan_id": row["id"], "note": "Check synthetic evidence."}
        assert (
            await client.post(
                blue + "/status",
                json={
                    "verification_scan_id": row["id"],
                    "status": "RESOLVED",
                    "rationale": check["note"],
                },
            )
        ).status_code == 409
        assert (await client.post(rem_url, json=check)).status_code == 409
        result = (
            await client.post(
                verify,
                json={
                    **check,
                    "remediation_id": remediation["id"],
                    "resolve_if_verified": True,
                },
            )
        ).json()
        assert result["result"] == "INCONCLUSIVE", result
        assert reason in result["limitations"]
        assert result["finding_status"] == "OPEN"
        assert result["remediation_verification"] == "FAILED"

    other = await clean_review("different-review")
    await blocked(other, "detector_not_covered")
    with session() as db, db.begin():
        for target in db.scalars(
            select(ScanTarget).where(ScanTarget.scan_id == UUID(other["id"]))
        ):
            db.delete(target)
    await blocked(other, "target_file_not_in_scan_targets")
    row = await clean_review("synthetic-review")
    with session() as db, db.begin():
        db.get(RepositoryBranch, UUID(row["branch_id"]), with_for_update=True)
        await blocked(row, "evidence_historical")
    evidence = endpoint(row) + "/evidence"
    for setting in ("ASSESSMENT_POLICY_DIGEST", "ASSESSMENT_PUBLIC_KEY"):
        with monkeypatch.context() as scoped:
            scoped.setenv(setting, "b" * 64)
            assert (await client.get(evidence)).json()["state"] == "HISTORICAL"
            await blocked(row, "evidence_historical")
    with session() as db, db.begin():
        branch = db.get(RepositoryBranch, UUID(row["branch_id"]))
        branch.observed_sha = "a" * 40
    await blocked(row, "evidence_historical")
    sid = UUID(row["id"])
    with session() as db, db.begin():
        db.get(RepositoryBranch, UUID(row["branch_id"])).observed_sha = row[
            "coverage_details"
        ]["sha"]
        scan = db.get(Scan, sid)
        saved = scan.coverage_details
        scan.coverage_details = {**saved, "packet_digest": "0" * 64}
    assert (await client.get(evidence)).json()["state"] == "MISMATCH"
    await blocked(row, "evidence_mismatch")
    with session() as db, db.begin():
        db.get(Scan, sid).coverage_details = {
            k: v for k, v in saved.items() if k != "receipt"
        }
    assert (await client.get(evidence)).json()["state"] == "UNAVAILABLE"
    await blocked(row, "evidence_unavailable")
    with session() as db, db.begin():
        db.get(Scan, sid).coverage_details = saved
    assert (await client.get(evidence)).json()["state"] == "CURRENT"
    result = (
        await client.post(
            verify,
            json={
                "verification_scan_id": row["id"],
                "resolve_if_verified": True,
                "note": "Confirmed fresh review.",
                "remediation_id": remediation["id"],
            },
        )
    ).json()
    assert result["result"] == "VERIFIED_FIXED", result
    assert result["finding_status"] == "RESOLVED"
    assert result["remediation_verification"] == "VERIFIED"
    assert baseline(row) == sid
    replay = (
        await client.post(
            verify, json={"verification_scan_id": first["id"], "note": "Old finding."}
        )
    ).json()
    assert replay["result"] == "INCONCLUSIVE"
    assert replay["finding_status"] == "RESOLVED"
    with session() as db, db.begin():
        occ = db.get(VulnerabilityOccurrence, UUID(finding["id"]))
        occ.end_line = 2
    assert (await client.get(endpoint(first) + "/evidence")).json()[
        "state"
    ] == "MISMATCH"
