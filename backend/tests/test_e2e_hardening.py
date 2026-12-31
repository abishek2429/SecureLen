"""End-to-end journey, hardening regressions and comparison protocol tests (Prompt 17)."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest
from helpers import account, seed_current_receipt
from sqlalchemy import select
from test_github import integration

from app.database import session
from app.enums import Connection, Coverage, Lifecycle, ScanStatus, Severity, Validation
from app.graph.analysis import VERSION as GRAPH_VERSION
from app.models import (
    CodeRelationship,
    Commit,
    ImportGraph,
    Repository,
    RepositoryBranch,
    RepositorySnapshot,
    Scan,
    ScanTarget,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.red_team import service as red_service
from app.scanners.contracts import OSV, SEMGREP, State

RED_POLICY = "b" * 64
DYN_POLICY = "f" * 64
LAB_ORIGIN = "http://lab.internal:3000"


@pytest.mark.anyio
@integration
async def test_end_to_end_journey_and_hardening_guards(client, monkeypatch):
    monkeypatch.setenv("RED_TEAM_ENABLED", "true")
    monkeypatch.setenv("RED_TEAM_POLICY_DIGEST", RED_POLICY)
    monkeypatch.setenv("DYNAMIC_IMPORT_ENABLED", "true")
    monkeypatch.setenv("DYNAMIC_POLICY_DIGEST", DYN_POLICY)
    monkeypatch.setenv("DYNAMIC_ALLOWED_ORIGINS", json.dumps([LAB_ORIGIN]))

    # 1. Owner registers, creates project via API.
    owner = await account(client)
    owner_headers = dict(client.headers)
    proj = (
        await client.post("/api/v1/projects", json={"name": "E2E-" + uuid4().hex[:6]})
    ).json()

    # 2. Seed connected repo, two commits, import graph, baseline finding + unrelated OSV finding.
    now = datetime.now(UTC)
    with session() as db, db.begin():
        user = db.scalar(select(User).where(User.email == owner["email"]))
        repo = Repository(
            project_id=proj["id"],
            provider="github",
            github_repository_id=int.from_bytes(uuid4().bytes[:4], "big") or 1,
            url="https://example.invalid/e2e",
            default_branch="Dev",
            status=Connection.CONNECTED,
            connected_at=now,
        )
        db.add(repo)
        db.flush()
        c1 = Commit(
            repository_id=repo.id,
            sha="1" * 40,
            authored_at=now - timedelta(minutes=10),
            committed_at=now - timedelta(minutes=10),
        )
        c2 = Commit(
            repository_id=repo.id,
            sha="2" * 40,
            authored_at=now,
            committed_at=now,
        )
        db.add_all([c1, c2])
        db.flush()
        branch = RepositoryBranch(
            repository_id=repo.id,
            name="Dev",
            latest_commit_id=c2.id,
            observed_sha=c2.sha,
            monitoring=True,
        )
        db.add(branch)
        db.flush()

        s1 = Scan(
            repository_id=repo.id,
            branch_id=branch.id,
            commit_id=c1.id,
            scan_type="FULL",
            status=ScanStatus.COMPLETED,
            trigger="INITIAL",
            created_at=now - timedelta(minutes=10),
            started_at=now - timedelta(minutes=10),
            completed_at=now - timedelta(minutes=9),
            coverage=Coverage.COMPLETE,
            coverage_details={
                "sha": c1.sha,
                "snapshot": "3" * 64,
                "policy": "4" * 64,
                "limited": False,
                "packet_digest": "5" * 64,
                "tools": {
                    SEMGREP.name: {
                        "state": State.COMPLETED,
                        "artifact": SEMGREP.sha256,
                        "confirmed": 2,
                        "carried": 0,
                    },
                    OSV.name: {"state": State.COMPLETED, "confirmed": 1, "carried": 0},
                },
            },
        )
        s2_clean = Scan(
            repository_id=repo.id,
            branch_id=branch.id,
            commit_id=c2.id,
            base_commit_id=c1.id,
            scan_type="INCREMENTAL",
            status=ScanStatus.COMPLETED,
            trigger="PUSH",
            created_at=now,
            started_at=now,
            completed_at=now + timedelta(seconds=5),
            coverage=Coverage.COMPLETE,
            coverage_details={
                "limited": False,
                "tools": {
                    SEMGREP.name: {
                        "state": State.COMPLETED,
                        "confirmed": 1,
                        "carried": 1,
                    }
                },
            },
        )
        s2_clean.coverage_details["carried"] = ["api.py"]
        db.add_all([s1, s2_clean])
        db.flush()

        f_api_1 = SourceFile(
            commit_id=c1.id, path="api.py", language="python", content_hash="6" * 64
        )
        f_db_1 = SourceFile(
            commit_id=c1.id, path="db.py", language="python", content_hash="7" * 64
        )
        f_req_1 = SourceFile(
            commit_id=c1.id,
            path="requirements.txt",
            language=None,
            content_hash="8" * 64,
        )
        f_db_2 = SourceFile(
            commit_id=c2.id, path="db.py", language="python", content_hash="9" * 64
        )
        f_api_2 = SourceFile(
            commit_id=c2.id,
            path="api.py",
            language="python",
            content_hash=f_api_1.content_hash,
        )
        db.add_all([f_api_1, f_db_1, f_req_1, f_db_2, f_api_2])
        db.flush()
        snap = RepositorySnapshot(
            repository_id=repo.id,
            commit_id=c1.id,
            sha=c1.sha,
            status="AVAILABLE",
            inventory={"files": 3, "limited": False, "features": {}},
            digest="3" * 64,
            last_used_at=now,
        )
        graph = ImportGraph(
            commit_id=c1.id,
            extractor=GRAPH_VERSION,
            digest="3" * 64,
            parsed=2,
            gaps={},
        )
        db.add_all([snap, graph])
        db.flush()
        db.add(
            CodeRelationship(
                commit_id=c1.id,
                graph_id=graph.id,
                source_file_id=f_api_1.id,
                target_file_id=f_db_1.id,
                kind="IMPORTS",
                source_line=1,
            )
        )
        db.add(
            ScanTarget(
                scan_id=s2_clean.id,
                commit_id=c2.id,
                file_id=f_db_2.id,
                reason="DIRECT",
            )
        )
        seed_current_receipt(
            monkeypatch, db, repo, branch, s2_clean, c2, [f_db_2, f_api_2]
        )
        v_sqli = Vulnerability(
            repository_id=repo.id,
            branch_id=branch.id,
            fingerprint="a" * 64,
            category="sql-injection",
            cwe="CWE-89",
            severity=Severity.HIGH,
            detection_source=SEMGREP.name,
            first_scan_id=s1.id,
            last_scan_id=s1.id,
            status=Lifecycle.OPEN,
        )
        v_osv = Vulnerability(
            repository_id=repo.id,
            branch_id=branch.id,
            fingerprint="c" * 64,
            category="GHSA-abcd-1234-efgh",
            severity=Severity.MEDIUM,
            detection_source=OSV.name,
            first_scan_id=s1.id,
            last_scan_id=s1.id,
            status=Lifecycle.OPEN,
        )
        db.add_all([v_sqli, v_osv])
        db.flush()
        o_sqli = VulnerabilityOccurrence(
            branch_id=branch.id,
            vulnerability_id=v_sqli.id,
            scan_id=s1.id,
            commit_id=c1.id,
            file_id=f_db_1.id,
            start_line=4,
            end_line=6,
            scanner=SEMGREP.name,
            validation=Validation.PENDING,
        )
        db.add(o_sqli)
        db.flush()
        ids = {
            "repo_id": str(repo.id),
            "branch_id": str(branch.id),
            "s2_clean": str(s2_clean.id),
            "v_sqli": str(v_sqli.id),
            "v_osv": str(v_osv.id),
            "o_sqli": str(o_sqli.id),
            "user_id": str(user.id),
        }

    # 3. Hardening guard: invalid DefectDojo tool and bad scanner filter return 422.
    assert (
        await client.get(
            f"/api/v1/blue-team/repositories/{ids['repo_id']}/export/defectdojo",
            params={"branch_id": ids["branch_id"], "tool": "evil/../tool"},
        )
    ).status_code == 422
    assert (
        await client.get(
            f"/api/v1/blue-team/repositories/{ids['repo_id']}/findings",
            params={"scanner": "INVALID SCANNER!"},
        )
    ).status_code == 422

    # 4. Red Team request -> approve -> execute -> VERIFIED decision.
    rt = (
        await client.post(
            "/api/v1/red-team/reviews",
            json={
                "vulnerability_id": ids["v_sqli"],
                "occurrence_id": ids["o_sqli"],
                "action": "ENTRY_POINT_TRACE",
                "policy_digest": RED_POLICY,
                "scope": {"paths": ["db.py", "api.py"], "max_hops": 4},
                "justification": "Trace entry point for SQLi.",
            },
        )
    ).json()
    with patch("app.red_team.service.Celery") as mock_celery:
        mock_celery.return_value.__enter__.return_value = MagicMock()
        await client.post(
            f"/api/v1/red-team/reviews/{rt['id']}/approve",
            json={"policy_digest": RED_POLICY},
        )
    red_service.execute(rt["id"])
    traced = (await client.get(f"/api/v1/red-team/reviews/{rt['id']}")).json()
    assert traced["proof_strength"] == "IMPORT_GRAPH_CANDIDATE"
    assert traced["entry_points"][0]["path"] == "api.py"
    await client.post(
        f"/api/v1/red-team/reviews/{rt['id']}/decision",
        json={
            "verdict": "VERIFIED",
            "evidence_digest": traced["evidence_digest"],
            "confidence": 0.9,
            "decision_note": "Verified from signed evidence and import edge.",
        },
    )

    # 5. Blue Team reflects elevated P1 priority; offline guidance works without AI.
    bt_detail = (await client.get(f"/api/v1/blue-team/findings/{ids['v_sqli']}")).json()
    assert bt_detail["priority"] == "P1"
    guide = (
        await client.get(f"/api/v1/remediation/findings/{ids['v_sqli']}/guidance")
    ).json()
    assert guide["ai_used"] is False
    assert guide["playbook_key"] == "sql-injection"

    # 6. Scoped offline fix verification marks VERIFIED_FIXED & resolves only v_sqli.
    rem = (
        await client.post(
            f"/api/v1/blue-team/findings/{ids['v_sqli']}/remediations",
            json={
                "description": "Use parameterized SQL.",
                "source": "MANUAL",
                "occurrence_id": ids["o_sqli"],
            },
        )
    ).json()
    verified = (
        await client.post(
            f"/api/v1/remediation/findings/{ids['v_sqli']}/verify",
            json={
                "verification_scan_id": ids["s2_clean"],
                "remediation_id": rem["id"],
                "resolve_if_verified": True,
                "note": "Clean complete retest.",
            },
        )
    ).json()
    assert verified["result"] == "VERIFIED_FIXED"
    assert verified["finding_status"] == "RESOLVED"
    assert (await client.get(f"/api/v1/blue-team/findings/{ids['v_osv']}")).json()[
        "status"
    ] == "OPEN"

    # 7. Dynamic lab report import leaves static baseline untouched.
    dyn = await client.post(
        f"/api/v1/dynamic/repositories/{ids['repo_id']}/imports",
        json={
            "branch_id": ids["branch_id"],
            "authorization_ref": "LAB-E2E-1",
            "policy_digest": DYN_POLICY,
            "target_origin": LAB_ORIGIN,
            "authorized_at": (now - timedelta(minutes=2)).isoformat(),
            "expires_at": (now + timedelta(minutes=20)).isoformat(),
            "budgets": {
                "max_requests": 100,
                "max_duration_seconds": 120,
                "redirects_allowed": False,
            },
            "report_json": json.dumps(
                {
                    "@version": "2.17.1",
                    "site": [{"@name": LAB_ORIGIN, "alerts": []}],
                }
            ),
        },
    )
    assert dyn.status_code == 201

    # 8. Tenant-isolated report captures exact full vs incremental counts.
    report = (
        await client.get(f"/api/v1/reports/repositories/{ids['repo_id']}/summary")
    ).json()
    assert report["comparison"]["full"]["confirmed_units"] == 3
    assert report["comparison"]["incremental"]["confirmed_units"] == 1
    assert report["comparison"]["incremental"]["carried_units"] == 1
    assert report["findings"]["by_status"]["RESOLVED"] == 1
    assert report["findings"]["by_status"]["OPEN"] == 1
    assert report["dynamic_assessments"]["imported_reports"] == 1

    # 9. Foreign user receives 404 across every platform surface.
    await account(client)
    for path in (
        f"/api/v1/red-team/reviews/{rt['id']}",
        f"/api/v1/blue-team/repositories/{ids['repo_id']}/findings",
        f"/api/v1/blue-team/findings/{ids['v_sqli']}",
        f"/api/v1/remediation/findings/{ids['v_sqli']}/guidance",
        f"/api/v1/dynamic/repositories/{ids['repo_id']}/assessments",
        f"/api/v1/reports/repositories/{ids['repo_id']}/summary",
        f"/api/v1/reports/repositories/{ids['repo_id']}/dependencies",
    ):
        assert (await client.get(path)).status_code == 404, path

    client.headers.clear()
    client.headers.update(owner_headers)
    assert (
        await client.get(f"/api/v1/reports/repositories/{ids['repo_id']}/summary")
    ).status_code == 200
