"""Unit and PostgreSQL tests for offline guidance, AI suggestions and fix retests."""

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from uuid import uuid4

import pytest
from helpers import account, seed_current_receipt
from sqlalchemy import select
from test_github import integration

from app.database import session
from app.enums import Connection, Coverage, Lifecycle, ScanStatus, Severity, Validation
from app.intelligence import assistant, guidance
from app.models import (
    AuditLog,
    Commit,
    Project,
    Remediation,
    Repository,
    RepositoryBranch,
    Scan,
    ScanTarget,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.scanners.contracts import SEMGREP, State

POLICY = "d" * 64
WRONG_POLICY = "e" * 64
CANARY_SECRET = "sk-testcanary1234567890abcdef"
CANARY_GH = "ghp_1234567890abcdefghijklmnop"


class FakeProvider:
    def __init__(self, response):
        self.response = response
        self.last_context = None

    def summarize(self, *, redacted_context: str) -> str:
        self.last_context = redacted_context
        return self.response


def test_offline_playbooks_and_secret_redaction():
    assert guidance.select_playbook("gitleaks", "rule-1", None) == "secret"
    assert (
        guidance.select_playbook("osv-scanner", "GHSA-1234-5678-abcd", None)
        == "dependency"
    )
    assert guidance.select_playbook("semgrep", "sqli", "CWE-89") == "sql-injection"
    assert guidance.select_playbook("semgrep", "dom-xss", None) == "xss"
    assert guidance.select_playbook("semgrep", "cmd", "CWE-78") == "command-injection"
    assert guidance.select_playbook("semgrep", "file", "CWE-22") == "path-traversal"
    assert guidance.select_playbook("semgrep", "fetch", "CWE-918") == "ssrf"
    assert guidance.select_playbook("semgrep", "custom-rule", None) == "generic"

    g = guidance.build_offline_guidance(
        scanner="semgrep", category="sql-injection", cwe="CWE-89", advisory_id=None
    )
    assert g["ai_used"] is False
    assert g["playbook_key"] == "sql-injection"
    assert g["steps"]

    raw = (
        f"api_key='{CANARY_SECRET}' token={CANARY_GH} "
        "Authorization: Bearer abcdefghijklmnopqrstuvwx "
        "AKIAIOSFODNN7EXAMPLE "
        "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
    )
    cleaned, count = guidance.redact_secrets(raw)
    assert count >= 5
    for leaked in (CANARY_SECRET, CANARY_GH, "AKIAIOSFODNN7EXAMPLE", "SECRET"):
        assert leaked not in cleaned


def test_parse_grounded_response_rejects_hallucinations():
    allowed = {"file.py", "CWE-89"}
    good = json.dumps(
        {
            "summary": "Parameterize query.",
            "steps": ["Use bind params."],
            "proposed_change": "cursor.execute('SELECT 1 WHERE id=%s', (x,))",
            "evidence_references": ["file.py", "CWE-89"],
            "limitations": ["Static metadata only."],
        }
    )
    assert (
        assistant.parse_grounded_response(good, allowed).summary
        == "Parameterize query."
    )
    bad_ref = json.dumps(
        {
            "summary": "Parameterize query.",
            "steps": ["Use bind params."],
            "evidence_references": ["foreign-file.py"],
        }
    )
    with pytest.raises(ValueError, match="ungrounded_reference"):
        assistant.parse_grounded_response(bad_ref, allowed)
    with pytest.raises(ValueError):
        assistant.parse_grounded_response("not json", allowed)


def _seed_remediation_fixture(email, monkeypatch):
    now = datetime.now(UTC)
    with session() as db, db.begin():
        user = db.scalar(select(User).where(User.email == email))
        project = Project(owner_id=user.id, name="Intel-" + uuid4().hex[:8])
        db.add(project)
        db.flush()
        repo = Repository(
            project_id=project.id,
            provider="github",
            github_repository_id=int.from_bytes(uuid4().bytes[:4], "big") or 1,
            url="https://example.invalid/intel",
            default_branch="Dev",
            status=Connection.CONNECTED,
            connected_at=now,
        )
        db.add(repo)
        db.flush()
        commits = [
            Commit(
                repository_id=repo.id,
                sha=str(i) * 40,
                authored_at=now - timedelta(minutes=(5 - i) * 5),
                committed_at=now - timedelta(minutes=(5 - i) * 5),
            )
            for i in range(1, 6)
        ]
        db.add_all(commits)
        db.flush()
        branch = RepositoryBranch(
            repository_id=repo.id,
            name="Dev",
            latest_commit_id=commits[-1].id,
            observed_sha=commits[-1].sha,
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
            state=State.COMPLETED,
        ):
            s = Scan(
                repository_id=repo.id,
                branch_id=branch.id,
                commit_id=commit.id,
                scan_type="FULL",
                status=ScanStatus.COMPLETED,
                trigger="MANUAL",
                created_at=created_at,
                started_at=created_at,
                completed_at=created_at + timedelta(seconds=1),
                coverage=coverage,
                coverage_details={
                    "limited": limited,
                    "tools": {SEMGREP.name: {"state": state}},
                },
            )
            db.add(s)
            db.flush()
            return s

        s1_old = mk_scan(commits[0], now - timedelta(minutes=25))
        s2_seen = mk_scan(commits[1], now - timedelta(minutes=20))
        s3_partial = mk_scan(
            commits[2],
            now - timedelta(minutes=15),
            coverage=Coverage.PARTIAL,
            limited=True,
            state=State.PARTIAL,
        )
        s4_wrong_scope = mk_scan(commits[3], now - timedelta(minutes=10))
        s5_clean = mk_scan(commits[4], now - timedelta(minutes=5))

        files = {}
        for idx, commit in enumerate(commits):
            f_app = SourceFile(
                commit_id=commit.id,
                path="app.py",
                language="python",
                content_hash=str(idx + 1) * 64,
            )
            f_other = SourceFile(
                commit_id=commit.id,
                path="other.py",
                language="python",
                content_hash=str(idx + 5) * 64,
            )
            db.add_all([f_app, f_other])
            db.flush()
            files[commit.id] = (f_app, f_other)

        # Scope targets on s4 exclude app.py; s5 includes app.py.
        db.add(
            ScanTarget(
                scan_id=s4_wrong_scope.id,
                commit_id=commits[3].id,
                file_id=files[commits[3].id][1].id,
                reason="INITIAL_FULL",
            )
        )
        db.add(
            ScanTarget(
                scan_id=s5_clean.id,
                commit_id=commits[4].id,
                file_id=files[commits[4].id][0].id,
                reason="INITIAL_FULL",
            )
        )
        seed_current_receipt(
            monkeypatch, db, repo, branch, s5_clean, commits[4], files[commits[4].id]
        )
        vuln = Vulnerability(
            repository_id=repo.id,
            branch_id=branch.id,
            fingerprint="a" * 64,
            category="sql-injection",
            cwe="CWE-89",
            severity=Severity.HIGH,
            detection_source=SEMGREP.name,
            first_scan_id=s2_seen.id,
            last_scan_id=s2_seen.id,
            status=Lifecycle.OPEN,
        )
        db.add(vuln)
        db.flush()
        occ = VulnerabilityOccurrence(
            branch_id=branch.id,
            vulnerability_id=vuln.id,
            scan_id=s2_seen.id,
            commit_id=commits[1].id,
            file_id=files[commits[1].id][0].id,
            start_line=10,
            end_line=12,
            scanner=SEMGREP.name,
            validation=Validation.PENDING,
        )
        db.add(occ)
        db.flush()
        return {
            "user_id": user.id,
            "vulnerability_id": vuln.id,
            "occurrence_id": occ.id,
            "s1_old": s1_old.id,
            "s2_seen": s2_seen.id,
            "s3_partial": s3_partial.id,
            "s4_wrong_scope": s4_wrong_scope.id,
            "s5_clean": s5_clean.id,
        }


@pytest.mark.anyio
@integration
async def test_offline_guidance_ai_gates_and_scoped_verification(client, monkeypatch):
    owner = await account(client)
    owner_headers = dict(client.headers)
    ids = _seed_remediation_fixture(owner["email"], monkeypatch)

    # Offline guidance works with AI disabled (default).
    g_resp = await client.get(
        f"/api/v1/remediation/findings/{ids['vulnerability_id']}/guidance"
    )
    assert g_resp.status_code == 200, g_resp.text
    assert g_resp.json()["ai_used"] is False
    assert g_resp.json()["playbook_key"] == "sql-injection"

    # AI suggestion fails closed (503) when disabled.
    assert (
        await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/suggest",
            json={"policy_digest": POLICY},
        )
    ).status_code == 503

    # Cross-user isolation returns 404 everywhere.
    other = await account(client)
    with monkeypatch.context() as scoped:
        foreign = _seed_remediation_fixture(other["email"], scoped)
    assert (
        await client.get(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/guidance"
        )
    ).status_code == 404
    assert (
        await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/verify",
            json={
                "verification_scan_id": str(ids["s5_clean"]),
                "note": "foreign check",
            },
        )
    ).status_code == 404

    client.headers.clear()
    client.headers.update(owner_headers)
    result = (
        await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/verify",
            json={
                "verification_scan_id": str(foreign["s5_clean"]),
                "note": "Unknown scan.",
            },
        )
    ).json()
    assert result["commit_sha"] is None and result["limitations"] == ["scan_not_found"]
    monkeypatch.setenv("AI_REMEDIATION_ENABLED", "true")
    monkeypatch.setenv("AI_DATA_POLICY_DIGEST", POLICY)

    # Policy mismatch -> 409; snippet without consent -> 422; default provider -> 503.
    assert (
        await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/suggest",
            json={"policy_digest": WRONG_POLICY},
        )
    ).status_code == 409
    assert (
        await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/suggest",
            json={"policy_digest": POLICY, "snippet": "SELECT * FROM users"},
        )
    ).status_code == 422
    assert (
        await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/suggest",
            json={"policy_digest": POLICY},
        )
    ).status_code == 503

    # Injected provider receives redacted snippet and grounded metadata; rejects hallucinated refs.
    bad_provider = FakeProvider(
        json.dumps(
            {
                "summary": "Fix it.",
                "steps": ["Step 1"],
                "evidence_references": ["nonexistent.py"],
            }
        )
    )
    with patch("app.intelligence.assistant.get_provider", return_value=bad_provider):
        assert (
            await client.post(
                f"/api/v1/remediation/findings/{ids['vulnerability_id']}/suggest",
                json={
                    "policy_digest": POLICY,
                    "occurrence_id": str(ids["occurrence_id"]),
                    "external_code_consent": True,
                    "snippet": f"key='{CANARY_SECRET}'\ncursor.execute('SELECT ' + uid)",
                },
            )
        ).status_code == 503
    assert CANARY_SECRET not in bad_provider.last_context

    good_provider = FakeProvider(
        json.dumps(
            {
                "summary": "Use parameterized SQL bindings.",
                "steps": ["Replace concatenation with bind parameter."],
                "proposed_change": "cursor.execute('SELECT * FROM users WHERE id = %s', (uid,))",
                "evidence_references": ["app.py", "CWE-89", str(ids["occurrence_id"])],
                "limitations": ["Review business logic manually."],
            }
        )
    )
    with patch("app.intelligence.assistant.get_provider", return_value=good_provider):
        suggested = await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/suggest",
            json={
                "policy_digest": POLICY,
                "occurrence_id": str(ids["occurrence_id"]),
                "external_code_consent": True,
                "snippet": f"token={CANARY_GH}\ncursor.execute('SELECT ' + uid)",
            },
        )
    assert suggested.status_code == 201, suggested.text
    s_data = suggested.json()
    assert s_data["auto_applied"] is False
    assert s_data["source"] == "AI_ASSISTED"
    assert s_data["verification"] == "PENDING"
    assert s_data["redactions_applied"] >= 1
    assert CANARY_GH not in good_provider.last_context
    rem_id = s_data["remediation_id"]

    # Scoped offline retests (no AI): older, partial, and missing-scope scans stay INCONCLUSIVE.
    for scan_key, expected_note in (
        ("s1_old", "scan_older_than_last_observation"),
        ("s3_partial", "scan_incomplete_or_limited"),
        ("s4_wrong_scope", "target_file_not_in_scan_targets"),
    ):
        resp = await client.post(
            f"/api/v1/remediation/findings/{ids['vulnerability_id']}/verify",
            json={
                "verification_scan_id": str(ids[scan_key]),
                "remediation_id": rem_id,
                "resolve_if_verified": True,
                "note": f"Check {scan_key}",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["result"] == "INCONCLUSIVE"
        assert body["ai_used"] is False
        assert expected_note in body["limitations"]
        assert body["remediation_verification"] == "PENDING"
        assert body["finding_status"] == "OPEN"

    # An old positive cannot invalidate a newer decision.
    present_resp = await client.post(
        f"/api/v1/remediation/findings/{ids['vulnerability_id']}/verify",
        json={
            "verification_scan_id": str(ids["s2_seen"]),
            "remediation_id": rem_id,
            "note": "Still present in s2.",
        },
    )
    assert present_resp.json()["result"] == "INCONCLUSIVE"
    assert present_resp.json()["remediation_verification"] == "PENDING"

    # Complete covering scan absent finding -> VERIFIED_FIXED (does not close unless requested).
    verified_resp = await client.post(
        f"/api/v1/remediation/findings/{ids['vulnerability_id']}/verify",
        json={
            "verification_scan_id": str(ids["s5_clean"]),
            "remediation_id": rem_id,
            "resolve_if_verified": True,
            "note": "Clean retest in s5.",
        },
    )
    v_body = verified_resp.json()
    assert v_body["result"] == "VERIFIED_FIXED"
    assert v_body["remediation_verification"] == "VERIFIED"
    assert v_body["finding_status"] == "RESOLVED"
    assert all(v_body["checks"].values())

    with session() as db:
        assert db.get(Remediation, rem_id).source == "AI_ASSISTED"
        actions = set(
            db.scalars(
                select(AuditLog.action).where(
                    AuditLog.resource_id == ids["vulnerability_id"]
                )
            ).all()
        )
        assert {
            "intelligence.suggestion_rejected",
            "intelligence.suggestion_created",
            "verification.retest_recorded",
        }.issubset(actions)
