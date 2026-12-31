"""Unit and PostgreSQL tests for authorized dynamic lab report imports."""

import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from helpers import account
from pydantic import ValidationError
from sqlalchemy import select
from test_github import integration

from app.database import session
from app.dynamic import contracts as c
from app.enums import Connection
from app.models import (
    AuditLog,
    Project,
    Repository,
    RepositoryBranch,
    SourceFile,
    User,
)

POLICY = "f" * 64
WRONG_POLICY = "0" * 64
LAB_ORIGIN = "http://lab.internal:3000"
SECRET_CANARY = "SESSION_TOKEN_NEVER_PERSIST_999"


@pytest.mark.parametrize(
    "bad_origin",
    [
        "",
        "ftp://lab.internal:3000",
        "http://user:pass@lab.internal:3000",
        "http://lab.internal:3000/app",
        "http://lab.internal:3000?a=1",
        "http://*.lab.internal:3000",
        "http://169.254.169.254",
        "http://metadata.google.internal",
        "HTTP://LAB.INTERNAL:3000",
    ],
)
def test_origin_containment_rejects_unsafe_targets(bad_origin):
    with pytest.raises(ValueError):
        c.validate_authorized_origin(bad_origin)


def test_origin_and_uri_containment():
    assert c.validate_authorized_origin("http://lab.internal") == "http://lab.internal"
    assert (
        c.validate_authorized_origin("https://lab.internal") == "https://lab.internal"
    )
    assert c.validate_authorized_origin(LAB_ORIGIN) == LAB_ORIGIN
    with pytest.raises(ValueError):
        c.validate_authorized_origin("http://lab.internal:80/")
    assert c.check_uri_contained(
        "http://lab.internal:3000/api/login?pw=secret", LAB_ORIGIN
    ) == (
        LAB_ORIGIN,
        "/api/login",
    )
    for escaped in (
        "https://lab.internal:3000/api/login",
        "http://lab.internal:3001/api/login",
        "http://evil.example/api/login",
    ):
        with pytest.raises(ValueError):
            c.check_uri_contained(escaped, LAB_ORIGIN)


def test_budget_and_mode_reject_live_execution_and_redirects():
    with pytest.raises(ValidationError):
        c.BudgetInput(max_requests=10, max_duration_seconds=30, redirects_allowed=True)
    now = datetime.now(UTC)
    with pytest.raises(ValidationError):
        c.ImportLabReportRequest(
            branch_id=uuid4(),
            execution_mode="LIVE_SCAN",
            authorization_ref="LAB-1",
            policy_digest=POLICY,
            target_origin=LAB_ORIGIN,
            authorized_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(minutes=5),
            budgets={"max_requests": 100, "max_duration_seconds": 60},
            report_json="{}",
        )


def _zap_report(
    *,
    site_origin=LAB_ORIGIN,
    instance_uri=f"{LAB_ORIGIN}/rest/user?token={SECRET_CANARY}",
):
    return json.dumps(
        {
            "@version": "2.17.1",
            "site": [
                {
                    "@name": site_origin,
                    "alerts": [
                        {
                            "pluginid": "40018",
                            "alert": "SQL Injection",
                            "riskcode": "3",
                            "confidence": "2",
                            "cweid": "89",
                            "evidence": SECRET_CANARY,
                            "otherinfo": f"Cookie: {SECRET_CANARY}",
                            "instances": [
                                {
                                    "uri": instance_uri,
                                    "method": "GET",
                                    "param": "email",
                                    "attack": SECRET_CANARY,
                                    "evidence": SECRET_CANARY,
                                }
                            ],
                        }
                    ],
                }
            ],
        }
    )


def _seed_repo(email):
    now = datetime.now(UTC)
    with session() as db, db.begin():
        user = db.scalar(select(User).where(User.email == email))
        project = Project(owner_id=user.id, name="Dynamic-" + uuid4().hex[:8])
        db.add(project)
        db.flush()
        repo = Repository(
            project_id=project.id,
            provider="github",
            github_repository_id=int.from_bytes(uuid4().bytes[:4], "big") or 1,
            url="https://example.invalid/dynamic",
            default_branch="Dev",
            status=Connection.CONNECTED,
            connected_at=now,
        )
        db.add(repo)
        db.flush()
        branch = RepositoryBranch(
            repository_id=repo.id,
            name="Dev",
            monitoring=True,
        )
        db.add(branch)
        db.flush()
        return repo.id, branch.id


def _payload(
    branch_id,
    *,
    report_json=None,
    origin=LAB_ORIGIN,
    policy=POLICY,
    start_offset=-5,
    end_offset=30,
):
    now = datetime.now(UTC)
    return {
        "branch_id": str(branch_id),
        "execution_mode": "LAB_REPORT_IMPORT",
        "authorization_ref": "LAB-TICKET-42",
        "policy_digest": policy,
        "target_origin": origin,
        "authorized_at": (now + timedelta(minutes=start_offset)).isoformat(),
        "expires_at": (now + timedelta(minutes=end_offset)).isoformat(),
        "budgets": {
            "max_requests": 500,
            "max_duration_seconds": 300,
            "redirects_allowed": False,
        },
        "report_json": report_json if report_json is not None else _zap_report(),
    }


@pytest.mark.anyio
@integration
async def test_lab_report_import_gates_sanitization_and_isolation(client, monkeypatch):
    owner = await account(client)
    owner_headers = dict(client.headers)
    repo_id, branch_id = _seed_repo(owner["email"])

    # Disabled by default -> 503.
    assert (
        await client.post(
            f"/api/v1/dynamic/repositories/{repo_id}/imports", json=_payload(branch_id)
        )
    ).status_code == 503

    monkeypatch.setenv("DYNAMIC_IMPORT_ENABLED", "true")
    monkeypatch.setenv("DYNAMIC_POLICY_DIGEST", POLICY)
    monkeypatch.setenv("DYNAMIC_ALLOWED_ORIGINS", json.dumps([LAB_ORIGIN]))

    # Policy mismatch -> 409; unlisted target -> 403; expired/excessive window -> 409.
    assert (
        await client.post(
            f"/api/v1/dynamic/repositories/{repo_id}/imports",
            json=_payload(branch_id, policy=WRONG_POLICY),
        )
    ).status_code == 409
    assert (
        await client.post(
            f"/api/v1/dynamic/repositories/{repo_id}/imports",
            json=_payload(branch_id, origin="http://unlisted.example"),
        )
    ).status_code == 403
    assert (
        await client.post(
            f"/api/v1/dynamic/repositories/{repo_id}/imports",
            json=_payload(branch_id, start_offset=-30, end_offset=-1),
        )
    ).status_code == 409
    assert (
        await client.post(
            f"/api/v1/dynamic/repositories/{repo_id}/imports",
            json=_payload(branch_id, start_offset=-5, end_offset=120),
        )
    ).status_code == 409

    # Out-of-scope site or instance URI -> 422 and audit rejection.
    assert (
        await client.post(
            f"/api/v1/dynamic/repositories/{repo_id}/imports",
            json=_payload(
                branch_id, report_json=_zap_report(site_origin="http://other.example")
            ),
        )
    ).status_code == 422
    assert (
        await client.post(
            f"/api/v1/dynamic/repositories/{repo_id}/imports",
            json=_payload(
                branch_id,
                report_json=_zap_report(instance_uri="http://other.example/redirected"),
            ),
        )
    ).status_code == 422

    # Valid import succeeds, sanitizes raw evidence/query strings, and leaves static baseline untouched.
    resp = await client.post(
        f"/api/v1/dynamic/repositories/{repo_id}/imports", json=_payload(branch_id)
    )
    assert resp.status_code == 201, resp.text
    record = resp.json()
    assert record["status"] == "IMPORTED"
    assert record["execution_mode"] == "LAB_REPORT_IMPORT"
    assert record["tool_name"] == "zaproxy"
    assert record["tool_version"] == "2.17.1"
    assert record["alert_count"] == 1
    assert record["sanitized_alerts"][0]["path"] == "/rest/user"
    assert record["sanitized_alerts"][0]["cwe"] == "CWE-89"
    assert record["sanitized_alerts"][0]["severity"] == "HIGH"
    assert SECRET_CANARY not in json.dumps(record)
    assert "execution_deferred_no_isolated_lab" in record["limitations"]

    # Cross-user access returns 404 everywhere.
    await account(client)
    assert (
        await client.get(f"/api/v1/dynamic/assessments/{record['id']}")
    ).status_code == 404
    assert (
        await client.get(f"/api/v1/dynamic/repositories/{repo_id}/assessments")
    ).status_code == 404

    client.headers.clear()
    client.headers.update(owner_headers)
    listing = (
        await client.get(f"/api/v1/dynamic/repositories/{repo_id}/assessments")
    ).json()
    assert listing["total"] == 1

    with session() as db:
        branch = db.get(RepositoryBranch, branch_id)
        assert branch.baseline_scan_id is None
        assert db.scalars(select(SourceFile)).all() == []
        actions = set(
            db.scalars(
                select(AuditLog.action).where(
                    AuditLog.resource_id == record["id"],
                    AuditLog.resource_type == "dynamic_assessment",
                )
            ).all()
        )
        assert actions == {"dynamic.lab_report_imported"}
