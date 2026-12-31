"""Unit and PostgreSQL integration tests for Blue Team vulnerability management."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from helpers import account, seed_current_receipt
from pydantic import ValidationError
from sqlalchemy import select
from test_github import integration

from app.blue_team import contracts as c
from app.blue_team import service
from app.database import session
from app.enums import Connection, Coverage, Lifecycle, ScanStatus, Severity, Validation
from app.models import (
    AuditLog,
    Commit,
    Project,
    RedTeamReview,
    Repository,
    RepositoryBranch,
    Scan,
    ScanTarget,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.scanners.contracts import OSV, SEMGREP, State


def test_compute_priority_rules_and_unknown_severity():
    assert c.compute_priority(None, Lifecycle.OPEN) == (None, ["severity_unknown"])
    assert (
        c.compute_priority(None, Lifecycle.CONFIRMED, red_team_verified=True)[0] == "P2"
    )
    assert c.compute_priority(Severity.CRITICAL, Lifecycle.OPEN)[0] == "P1"
    assert c.compute_priority(Severity.HIGH, Lifecycle.OPEN)[0] == "P2"
    assert c.compute_priority(Severity.HIGH, Lifecycle.CONFIRMED)[0] == "P1"
    assert (
        c.compute_priority(Severity.HIGH, Lifecycle.OPEN, red_team_verified=True)[0]
        == "P1"
    )
    p, reasons = c.compute_priority(
        Severity.MEDIUM, Lifecycle.CONFIRMED, advisory_id="GHSA-1234-5678-abcd"
    )
    assert p == "P2"
    assert "advisory:GHSA-1234-5678-abcd" in reasons
    assert c.compute_priority(Severity.LOW, Lifecycle.OPEN)[0] == "P4"
    assert c.compute_priority(Severity.LOW, Lifecycle.CONFIRMED)[0] == "P3"


def test_advisory_and_cwe_validation():
    assert c.extract_advisory("osv-scanner", "GHSA-1234-5678-abcd") == {
        "advisory_id": "GHSA-1234-5678-abcd",
        "source": "osv",
        "intelligence_status": "advisory_id_only",
        "summary": None,
    }
    assert (
        c.extract_advisory("osv-scanner", "unstructured")["intelligence_status"]
        == "unavailable"
    )
    assert (
        c.extract_advisory("semgrep", "sql-injection")["intelligence_status"] == "none"
    )
    with pytest.raises(ValidationError):
        c.StatusUpdateRequest(
            status=Lifecycle.OPEN, rationale="bad cwe", cwe="not-a-cwe"
        )
    with pytest.raises(ValidationError):
        c.RemediationCreateRequest(
            description="fix", source="OSV_ADVISORY", advisory_id="bad id!"
        )
    with pytest.raises(ValidationError):
        c.RemediationCreateRequest(description="fix", source="UNTRUSTED_SOURCE")


def test_worker_registers_blue_team_task(monkeypatch):
    monkeypatch.setenv("REDIS_PASSWORD", "test-only-redis-password")
    from app.worker import create_worker

    w = create_worker()
    assert "securelen.blue.reconcile" in w.tasks
    assert w.conf.task_routes["securelen.blue.*"] == {"queue": "securelen.blue"}


def _seed_project_history(email, monkeypatch):
    now = datetime.now(UTC)
    with session() as db, db.begin():
        user = db.scalar(select(User).where(User.email == email))
        project = Project(owner_id=user.id, name="BlueTeam-" + uuid4().hex[:8])
        db.add(project)
        db.flush()
        repo = Repository(
            project_id=project.id,
            provider="github",
            github_repository_id=int.from_bytes(uuid4().bytes[:4], "big") or 1,
            url="https://example.invalid/blue-team",
            default_branch="Dev",
            status=Connection.CONNECTED,
            connected_at=now,
        )
        db.add(repo)
        db.flush()
        c1 = Commit(
            repository_id=repo.id,
            sha="1" * 40,
            authored_at=now - timedelta(minutes=20),
            committed_at=now - timedelta(minutes=20),
        )
        c2 = Commit(
            repository_id=repo.id,
            sha="2" * 40,
            authored_at=now - timedelta(minutes=10),
            committed_at=now - timedelta(minutes=10),
        )
        c3 = Commit(
            repository_id=repo.id,
            sha="3" * 40,
            authored_at=now,
            committed_at=now,
        )
        db.add_all([c1, c2, c3])
        db.flush()
        branch = RepositoryBranch(
            repository_id=repo.id,
            name="Dev",
            latest_commit_id=c3.id,
            observed_sha=c3.sha,
            monitoring=True,
        )
        db.add(branch)
        db.flush()

        def mk_scan(
            commit,
            created_at,
            *,
            coverage=Coverage.COMPLETE,
            limited=False,
            semgrep_state=State.COMPLETED,
            osv_state=State.COMPLETED,
        ):
            scan = Scan(
                repository_id=repo.id,
                branch_id=branch.id,
                commit_id=commit.id,
                scan_type="FULL",
                status=ScanStatus.COMPLETED,
                trigger="MANUAL",
                created_at=created_at,
                started_at=created_at,
                completed_at=created_at + timedelta(seconds=2),
                coverage=coverage,
                coverage_details={
                    "limited": limited,
                    "tools": {
                        SEMGREP.name: {"state": semgrep_state},
                        OSV.name: {"state": osv_state},
                    },
                },
            )
            db.add(scan)
            db.flush()
            return scan

        s1 = mk_scan(c1, now - timedelta(minutes=20))
        s2_partial = mk_scan(
            c2,
            now - timedelta(minutes=10),
            coverage=Coverage.PARTIAL,
            limited=True,
            semgrep_state=State.PARTIAL,
        )
        s3_clean = mk_scan(c3, now)

        f_app = SourceFile(
            commit_id=c1.id, path="app.py", language="python", content_hash="a" * 64
        )
        f_req = SourceFile(
            commit_id=c1.id,
            path="requirements.txt",
            language=None,
            content_hash="b" * 64,
        )
        f_app_c2 = SourceFile(
            commit_id=c2.id, path="app.py", language="python", content_hash="c" * 64
        )
        f_app_c3 = SourceFile(
            commit_id=c3.id, path="app.py", language="python", content_hash="d" * 64
        )
        db.add_all([f_app, f_req, f_app_c2, f_app_c3])
        db.flush()

        db.add(
            ScanTarget(
                scan_id=s3_clean.id,
                commit_id=c3.id,
                file_id=f_app_c3.id,
                reason="INITIAL_FULL",
            )
        )
        seed_current_receipt(monkeypatch, db, repo, branch, s3_clean, c3, [f_app_c3])
        # Finding 1: Semgrep HIGH finding seen in s1 and still absent in s3_clean.
        v_sast = Vulnerability(
            repository_id=repo.id,
            branch_id=branch.id,
            fingerprint="f" * 64,
            category="sql-injection",
            severity=Severity.HIGH,
            detection_source=SEMGREP.name,
            first_scan_id=s1.id,
            last_scan_id=s1.id,
            status=Lifecycle.OPEN,
        )
        # Finding 2: OSV advisory finding (must stay untouched by partial report / SAST export).
        v_osv = Vulnerability(
            repository_id=repo.id,
            branch_id=branch.id,
            fingerprint="e" * 64,
            category="GHSA-1234-5678-abcd",
            severity=Severity.MEDIUM,
            detection_source=OSV.name,
            first_scan_id=s1.id,
            last_scan_id=s1.id,
            status=Lifecycle.OPEN,
        )
        db.add_all([v_sast, v_osv])
        db.flush()
        o_sast_1 = VulnerabilityOccurrence(
            branch_id=branch.id,
            vulnerability_id=v_sast.id,
            scan_id=s1.id,
            commit_id=c1.id,
            file_id=f_app.id,
            start_line=10,
            end_line=12,
            scanner=SEMGREP.name,
            validation=Validation.PENDING,
        )
        o_osv_1 = VulnerabilityOccurrence(
            branch_id=branch.id,
            vulnerability_id=v_osv.id,
            scan_id=s1.id,
            commit_id=c1.id,
            file_id=f_req.id,
            start_line=1,
            end_line=1,
            scanner=OSV.name,
            validation=Validation.PENDING,
        )
        db.add_all([o_sast_1, o_osv_1])
        db.flush()
        # Verified Red Team review elevates v_sast priority from P2 -> P1.
        rt = RedTeamReview(
            repository_id=repo.id,
            branch_id=branch.id,
            scan_id=s1.id,
            commit_id=c1.id,
            vulnerability_id=v_sast.id,
            occurrence_id=o_sast_1.id,
            requested_by_id=user.id,
            decided_by_id=user.id,
            action="EVIDENCE_REVIEW",
            status="COMPLETED",
            policy_digest="9" * 64,
            branch_version=1,
            scope={
                "paths": ["app.py"],
                "dynamic_allowed": False,
                "network_allowed": False,
                "external_egress": False,
                "agent_execution": False,
            },
            justification="check",
            expires_at=now + timedelta(hours=1),
            decided_at=now,
            completed_at=now,
            verdict="VERIFIED",
            proof_strength="SIGNED_EVIDENCE",
            evidence_digest="8" * 64,
        )
        db.add(rt)
        db.flush()
        return {
            "user_id": user.id,
            "project_id": project.id,
            "repository_id": repo.id,
            "branch_id": branch.id,
            "s1": s1.id,
            "s2_partial": s2_partial.id,
            "s3_clean": s3_clean.id,
            "c1": c1.id,
            "c2": c2.id,
            "c3": c3.id,
            "f_app_c2": f_app_c2.id,
            "f_app_c3": f_app_c3.id,
            "v_sast": v_sast.id,
            "v_osv": v_osv.id,
            "o_sast_1": o_sast_1.id,
            "o_osv_1": o_osv_1.id,
        }


@pytest.mark.anyio
@integration
async def test_lifecycle_resolution_remediation_and_isolation(client, monkeypatch):
    owner = await account(client)
    owner_headers = dict(client.headers)
    ids = _seed_project_history(owner["email"], monkeypatch)

    # Listing exposes priority elevation from Red Team verification & OSV advisory link.
    listing = (
        await client.get(
            f"/api/v1/blue-team/repositories/{ids['repository_id']}/findings"
        )
    ).json()
    assert listing["total"] == 2
    by_id = {item["id"]: item for item in listing["items"]}
    assert by_id[str(ids["v_sast"])]["priority"] == "P1"
    assert "red_team_verified" in by_id[str(ids["v_sast"])]["priority_reasons"]
    assert by_id[str(ids["v_osv"])]["advisory"]["advisory_id"] == "GHSA-1234-5678-abcd"

    # Cross-user access returns 404 everywhere.
    await account(client)
    assert (
        await client.get(
            f"/api/v1/blue-team/repositories/{ids['repository_id']}/findings"
        )
    ).status_code == 404
    assert (
        await client.get(f"/api/v1/blue-team/findings/{ids['v_sast']}")
    ).status_code == 404
    assert (
        await client.get(
            f"/api/v1/blue-team/repositories/{ids['repository_id']}/export/defectdojo",
            params={"branch_id": str(ids["branch_id"]), "tool": "semgrep"},
        )
    ).status_code == 404

    client.headers.clear()
    client.headers.update(owner_headers)

    # Cannot resolve without a verification scan, with a partial scan, or with a scan still observing it.
    assert (
        await client.post(
            f"/api/v1/blue-team/findings/{ids['v_sast']}/status",
            json={"status": "RESOLVED", "rationale": "Missing scan."},
        )
    ).status_code == 409
    assert (
        await client.post(
            f"/api/v1/blue-team/findings/{ids['v_sast']}/status",
            json={
                "status": "RESOLVED",
                "rationale": "Partial scan must not close.",
                "verification_scan_id": str(ids["s2_partial"]),
            },
        )
    ).status_code == 409
    assert (
        await client.post(
            f"/api/v1/blue-team/findings/{ids['v_sast']}/status",
            json={
                "status": "RESOLVED",
                "rationale": "Still present in s1.",
                "verification_scan_id": str(ids["s1"]),
            },
        )
    ).status_code == 409

    # Create remediation linked to exact occurrence & commit; wrong occurrence rejected.
    assert (
        await client.post(
            f"/api/v1/blue-team/findings/{ids['v_sast']}/remediations",
            json={
                "description": "Wrong occurrence.",
                "occurrence_id": str(ids["o_osv_1"]),
            },
        )
    ).status_code == 404
    rem_resp = await client.post(
        f"/api/v1/blue-team/findings/{ids['v_sast']}/remediations",
        json={
            "description": "Use parameterized SQL queries.",
            "source": "MANUAL",
            "proposed_change": "cursor.execute('SELECT * FROM t WHERE id = %s', (uid,))",
            "occurrence_id": str(ids["o_sast_1"]),
            "priority": "P1",
        },
    )
    assert rem_resp.status_code == 201, rem_resp.text
    rem = rem_resp.json()
    assert rem["scan_id"] == str(ids["s1"])
    assert rem["commit_id"] == str(ids["c1"])
    assert rem["verification"] == "PENDING"

    # Partial scan cannot verify remediation.
    assert (
        await client.post(
            f"/api/v1/blue-team/remediations/{rem['id']}/verify",
            json={"verification_scan_id": str(ids["s2_partial"]), "note": "Partial."},
        )
    ).status_code == 409

    # Complete clean scan verifies remediation and allows RESOLVED transition.
    verified_rem = await client.post(
        f"/api/v1/blue-team/remediations/{rem['id']}/verify",
        json={"verification_scan_id": str(ids["s3_clean"]), "note": "Absent in s3."},
    )
    assert verified_rem.status_code == 200
    assert verified_rem.json()["verification"] == "VERIFIED"

    resolved = await client.post(
        f"/api/v1/blue-team/findings/{ids['v_sast']}/status",
        json={
            "status": "RESOLVED",
            "rationale": "Verified absent in complete scan s3.",
            "verification_scan_id": str(ids["s3_clean"]),
            "cwe": "CWE-89",
        },
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "RESOLVED"
    assert resolved.json()["cwe"] == "CWE-89"
    # Unaffected OSV finding remains OPEN.
    with session() as db:
        assert db.get(Vulnerability, ids["v_osv"]).status == Lifecycle.OPEN

    # Re-observing the resolved finding in a new scan reopens ONLY that finding;
    # the partial report preserves the unaffected OSV finding untouched!
    with session() as db, db.begin():
        db.add(
            VulnerabilityOccurrence(
                branch_id=ids["branch_id"],
                vulnerability_id=ids["v_sast"],
                scan_id=ids["s2_partial"],
                commit_id=ids["c2"],
                file_id=ids["f_app_c2"],
                start_line=15,
                end_line=16,
                scanner=SEMGREP.name,
                validation=Validation.PENDING,
            )
        )
    result = service.reconcile_branch_scan(
        str(ids["branch_id"]), str(ids["s2_partial"])
    )
    assert result == {"observed": 1, "reopened": 1, "preserved": 1, "partial": True}
    with session() as db:
        assert db.get(Vulnerability, ids["v_sast"]).status == Lifecycle.REOPENED
        assert db.get(Vulnerability, ids["v_osv"]).status == Lifecycle.OPEN
        actions = set(
            db.scalars(
                select(AuditLog.action).where(AuditLog.resource_id == ids["v_sast"])
            ).all()
        )
        assert {"blue_team.status_changed", "blue_team.reopened"}.issubset(actions)

    # Check occurrence timeline spans multiple commits cleanly.
    detail = (await client.get(f"/api/v1/blue-team/findings/{ids['v_sast']}")).json()
    assert [o["commit_sha"] for o in detail["occurrences"]] == ["1" * 40, "2" * 40]
    assert len(detail["remediations"]) == 1
    assert len(detail["red_team_reviews"]) == 1

    # OSV advisory remediation auto-links GHSA ID when source=OSV_ADVISORY.
    osv_rem = (
        await client.post(
            f"/api/v1/blue-team/findings/{ids['v_osv']}/remediations",
            json={
                "description": "Upgrade dependency to patched version.",
                "source": "OSV_ADVISORY",
                "occurrence_id": str(ids["o_osv_1"]),
            },
        )
    ).json()
    assert osv_rem["advisory_id"] == "GHSA-1234-5678-abcd"

    # DefectDojo one-way export isolates project/repo/branch/tool and disables closing old findings.
    export = (
        await client.get(
            f"/api/v1/blue-team/repositories/{ids['repository_id']}/export/defectdojo",
            params={"branch_id": str(ids["branch_id"]), "tool": "semgrep"},
        )
    ).json()
    assert export["authoritative_source"] == "securelen"
    assert export["mode"] == "one_way_export_only"
    assert export["close_old_findings"] is False
    assert (
        export["product_name"]
        == f"securelen:{ids['project_id']}:{ids['repository_id']}"
    )
    assert export["engagement_name"] == f"branch:{ids['branch_id']}:Dev"
    assert export["test_title"] == "tool:semgrep"
    assert len(export["findings"]) == 1
    assert export["findings"][0]["cwe"] == 89
    assert export["findings"][0]["active"] is True
    assert export["findings"][0]["file_path"] == "app.py"

    # Partial export for another tool does not leak or close semgrep findings.
    osv_export = (
        await client.get(
            f"/api/v1/blue-team/repositories/{ids['repository_id']}/export/defectdojo",
            params={"branch_id": str(ids["branch_id"]), "tool": "osv-scanner"},
        )
    ).json()
    assert len(osv_export["findings"]) == 1
    assert (
        osv_export["findings"][0]["unique_id_from_tool"]
        != export["findings"][0]["unique_id_from_tool"]
    )
