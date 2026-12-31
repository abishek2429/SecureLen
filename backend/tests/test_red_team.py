"""Unit and PostgreSQL integration tests for approval-gated Red Team coordination."""

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch
from uuid import uuid4

import networkx as nx
import pytest
from helpers import account
from pydantic import ValidationError
from sqlalchemy import select
from test_github import integration

from app.database import session
from app.enums import Connection, Coverage, Lifecycle, ScanStatus, Validation
from app.graph.analysis import VERSION as GRAPH_VERSION
from app.graph.service import View
from app.models import (
    AuditLog,
    CodeRelationship,
    Commit,
    ImportGraph,
    Project,
    RedTeamReview,
    Repository,
    RepositoryBranch,
    RepositorySnapshot,
    Scan,
    SourceFile,
    User,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.red_team import contracts as c
from app.red_team import service
from app.scanners.contracts import SEMGREP, State

POLICY = "b" * 64
OTHER_POLICY = "c" * 64


def _view(edges, *, gaps=None):
    graph = nx.DiGraph()
    for src, dst, line in edges:
        if not graph.has_edge(src, dst):
            graph.add_edge(src, dst, lines=set())
        graph[src][dst]["lines"].add(line)
    return View("a" * 40, nx.freeze(graph), graph.number_of_nodes(), gaps or {})


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/abs/path.py",
        "trailing/",
        "../escape.py",
        "a/../b.py",
        "a/./b.py",
        "a\\b.py",
        ".git/config",
        "src/.git/hooks/pre-commit",
        "bad\x00path.py",
        "bad\npath.py",
    ],
)
def test_scope_rejects_unsafe_paths(bad_path):
    with pytest.raises(ValidationError):
        c.ScopeInput(paths=[bad_path])


@pytest.mark.parametrize(
    "flag",
    ["dynamic_allowed", "network_allowed", "external_egress", "agent_execution"],
)
def test_scope_rejects_unrestricted_flags(flag):
    with pytest.raises(ValidationError):
        c.ScopeInput(paths=["app.py"], **{flag: True})


def test_review_request_rejects_unknown_action_and_fields():
    base = {
        "vulnerability_id": str(uuid4()),
        "occurrence_id": str(uuid4()),
        "action": "EVIDENCE_REVIEW",
        "policy_digest": POLICY,
        "scope": {"paths": ["app.py"]},
        "justification": "Check signed observation evidence.",
    }
    assert c.ReviewRequest(**base).action == "EVIDENCE_REVIEW"
    with pytest.raises(ValidationError):
        c.ReviewRequest(**{**base, "action": "EXPLOIT_TARGET"})
    with pytest.raises(ValidationError):
        c.ReviewRequest(**{**base, "extra_field": "nope"})
    with pytest.raises(ValidationError):
        c.ReviewRequest(**{**base, "policy_digest": "not-a-digest"})
    with pytest.raises(ValidationError):
        c.ScopeInput(paths=["app.py", "app.py"])


def test_trace_entry_points_chain_cycles_and_limits():
    view = _view(
        [
            ("routes/api.py", "services/auth.py", 12),
            ("services/auth.py", "db/query.py", 34),
            ("routes/admin.py", "db/query.py", 8),
        ],
        gaps={"dynamic_import": 1},
    )
    entries, gaps = service.trace_entry_points(view, "db/query.py", max_hops=4)
    assert gaps == ["graph_has_gaps"]
    assert [e["path"] for e in entries] == ["routes/admin.py", "routes/api.py"]
    assert entries[0]["chain"] == ["routes/admin.py", "db/query.py"]
    assert entries[0]["source_lines"] == [[8]]
    assert entries[0]["basis"] == "IMPORT_GRAPH"
    assert entries[0]["reachability"] == "CANDIDATE_ONLY"
    assert entries[1]["chain"] == ["routes/api.py", "services/auth.py", "db/query.py"]
    assert entries[1]["source_lines"] == [[12], [34]]

    capped, cap_gaps = service.trace_entry_points(view, "db/query.py", max_hops=1)
    assert [e["path"] for e in capped] == ["routes/admin.py"]
    assert "max_hops_reached" in cap_gaps

    patterned, _ = service.trace_entry_points(
        view, "db/query.py", max_hops=4, entry_point_patterns=["services/auth.py"]
    )
    assert any(
        e["path"] == "services/auth.py" and e["matched_pattern"] == "services/auth.py"
        for e in patterned
    )

    cyclic = _view([("a.py", "b.py", 1), ("b.py", "a.py", 2)])
    cyc_entries, cyc_gaps = service.trace_entry_points(cyclic, "a.py", max_hops=4)
    assert cyc_entries == []
    assert cyc_gaps == ["cycle_only_no_root"]

    missing_entries, missing_gaps = service.trace_entry_points(
        view, "missing.py", max_hops=4
    )
    assert missing_entries == []
    assert "target_not_in_graph" in missing_gaps


def test_evidence_digest_binds_exact_inputs():
    base = {
        "scan_id": uuid4(),
        "packet_digest": "1" * 64,
        "snapshot_digest": "2" * 64,
        "commit_sha": "a" * 40,
        "policy_digest": POLICY,
        "vulnerability_id": uuid4(),
        "occurrence_id": uuid4(),
        "file_path": "db/query.py",
        "file_hash": "3" * 64,
        "start_line": 10,
        "end_line": 12,
        "scanner": "semgrep",
        "category": "sql-injection",
    }
    first = c.evidence_digest(**base)
    assert first == c.evidence_digest(**base)
    assert first != c.evidence_digest(**{**base, "policy_digest": OTHER_POLICY})
    assert first != c.evidence_digest(**{**base, "start_line": 11})
    assert first != c.evidence_digest(**{**base, "packet_digest": None})


def test_worker_registers_red_team_task(monkeypatch):
    monkeypatch.setenv("REDIS_PASSWORD", "test-only-redis-password")
    from app.worker import create_worker

    w = create_worker()
    assert "securelen.red.review" in w.tasks
    assert w.conf.task_routes["securelen.red.*"] == {"queue": "securelen.red"}


def _seed_finding(
    email,
    *,
    signed=True,
    with_graph=True,
    vuln_status=Lifecycle.OPEN,
    repo_status=Connection.CONNECTED,
):
    now = datetime.now(UTC)
    with session() as db, db.begin():
        user = db.scalar(select(User).where(User.email == email))
        project = Project(owner_id=user.id, name="RedTeam-" + uuid4().hex[:8])
        db.add(project)
        db.flush()
        repo = Repository(
            project_id=project.id,
            provider="github",
            github_repository_id=int.from_bytes(uuid4().bytes[:4], "big") or 1,
            url="https://example.invalid/red-team",
            default_branch="Dev",
            status=repo_status,
            connected_at=now,
        )
        db.add(repo)
        db.flush()
        commit = Commit(
            repository_id=repo.id,
            sha=uuid4().hex + "0" * 8,
            authored_at=now,
            committed_at=now,
        )
        db.add(commit)
        db.flush()
        branch = RepositoryBranch(
            repository_id=repo.id,
            name="Dev",
            latest_commit_id=commit.id,
            observed_sha=commit.sha,
            monitoring=True,
        )
        db.add(branch)
        db.flush()
        details = {
            "sha": commit.sha,
            "snapshot": "4" * 64,
            "policy": "5" * 64,
            "limited": False,
            "tools": {
                SEMGREP.name: {
                    "state": State.COMPLETED if signed else State.PARTIAL,
                    "artifact": SEMGREP.sha256 if signed else "0" * 64,
                }
            },
        }
        if signed:
            details["packet_digest"] = "6" * 64
        scan = Scan(
            repository_id=repo.id,
            branch_id=branch.id,
            commit_id=commit.id,
            scan_type="FULL",
            status=ScanStatus.COMPLETED,
            trigger="MANUAL",
            started_at=now - timedelta(seconds=5),
            completed_at=now,
            coverage=Coverage.COMPLETE if signed else Coverage.PARTIAL,
            coverage_details=details,
        )
        db.add(scan)
        db.flush()
        if signed:
            branch.baseline_scan_id = scan.id

        files = {}
        for path, digest_char in (
            ("routes/api.py", "7"),
            ("services/auth.py", "8"),
            ("db/query.py", "9"),
        ):
            src = SourceFile(
                commit_id=commit.id,
                path=path,
                language="python",
                content_hash=digest_char * 64,
            )
            db.add(src)
            files[path] = src
        db.flush()

        if with_graph:
            snap = RepositorySnapshot(
                repository_id=repo.id,
                commit_id=commit.id,
                sha=commit.sha,
                status="AVAILABLE",
                inventory={"files": len(files), "limited": False, "features": {}},
                digest="4" * 64,
                last_used_at=now,
            )
            graph = ImportGraph(
                commit_id=commit.id,
                extractor=GRAPH_VERSION,
                digest="4" * 64,
                parsed=len(files),
                gaps={},
            )
            db.add_all([snap, graph])
            db.flush()
            db.add_all(
                [
                    CodeRelationship(
                        commit_id=commit.id,
                        graph_id=graph.id,
                        source_file_id=files["routes/api.py"].id,
                        target_file_id=files["services/auth.py"].id,
                        kind="IMPORTS",
                        source_line=3,
                    ),
                    CodeRelationship(
                        commit_id=commit.id,
                        graph_id=graph.id,
                        source_file_id=files["services/auth.py"].id,
                        target_file_id=files["db/query.py"].id,
                        kind="IMPORTS",
                        source_line=11,
                    ),
                ]
            )

        vuln = Vulnerability(
            repository_id=repo.id,
            branch_id=branch.id,
            fingerprint=uuid4().hex + uuid4().hex,
            category="sql-injection",
            detection_source=SEMGREP.name,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            status=vuln_status,
        )
        db.add(vuln)
        db.flush()
        occ = VulnerabilityOccurrence(
            branch_id=branch.id,
            vulnerability_id=vuln.id,
            scan_id=scan.id,
            commit_id=commit.id,
            file_id=files["db/query.py"].id,
            start_line=20,
            end_line=22,
            scanner=SEMGREP.name,
            validation=Validation.PENDING,
        )
        other_occ = VulnerabilityOccurrence(
            branch_id=branch.id,
            vulnerability_id=vuln.id,
            scan_id=scan.id,
            commit_id=commit.id,
            file_id=files["services/auth.py"].id,
            start_line=5,
            end_line=6,
            scanner=SEMGREP.name,
            validation=Validation.PENDING,
        )
        db.add_all([occ, other_occ])
        db.flush()
        return {
            "project_id": project.id,
            "repository_id": repo.id,
            "branch_id": branch.id,
            "scan_id": scan.id,
            "vulnerability_id": vuln.id,
            "occurrence_id": occ.id,
            "other_occurrence_id": other_occ.id,
        }


def _request_payload(ids, *, action="ENTRY_POINT_TRACE", paths=None, policy=POLICY):
    return {
        "vulnerability_id": str(ids["vulnerability_id"]),
        "occurrence_id": str(ids["occurrence_id"]),
        "action": action,
        "policy_digest": policy,
        "scope": {
            "paths": paths or ["db/query.py", "services/auth.py", "routes/api.py"],
            "max_hops": 4,
        },
        "justification": "Trace static evidence and import-graph entry points.",
    }


@pytest.mark.anyio
@integration
async def test_disabled_by_default(client, monkeypatch):
    monkeypatch.setenv("RED_TEAM_ENABLED", "false")
    user = await account(client)
    ids = _seed_finding(user["email"])
    resp = await client.post("/api/v1/red-team/reviews", json=_request_payload(ids))
    assert resp.status_code == 503


@pytest.mark.anyio
@integration
async def test_full_approval_trace_and_verified_decision(client, monkeypatch):
    monkeypatch.setenv("RED_TEAM_ENABLED", "true")
    monkeypatch.setenv("RED_TEAM_POLICY_DIGEST", POLICY)
    owner = await account(client)
    ids = _seed_finding(owner["email"], signed=True, with_graph=True)

    # Rejects policy mismatch and out-of-scope file path.
    assert (
        await client.post(
            "/api/v1/red-team/reviews", json=_request_payload(ids, policy=OTHER_POLICY)
        )
    ).status_code == 409
    assert (
        await client.post(
            "/api/v1/red-team/reviews",
            json=_request_payload(ids, paths=["routes/api.py"]),
        )
    ).status_code == 422
    assert (
        await client.post(
            "/api/v1/red-team/reviews",
            json=_request_payload(ids, paths=["db/query.py", "missing.py"]),
        )
    ).status_code == 422

    created = await client.post("/api/v1/red-team/reviews", json=_request_payload(ids))
    assert created.status_code == 201, created.text
    review = created.json()
    rid = review["id"]
    assert review["status"] == "PENDING_APPROVAL"
    assert review["verdict"] is None
    assert review["confidence"] is None

    # Duplicate active request for same occurrence + action is rejected.
    dup = await client.post("/api/v1/red-team/reviews", json=_request_payload(ids))
    assert dup.status_code == 409

    # Running worker before approval does nothing.
    service.execute(rid)
    assert (await client.get(f"/api/v1/red-team/reviews/{rid}")).json()[
        "status"
    ] == "PENDING_APPROVAL"

    # Explicit approval publishes only the opaque review UUID to securelen.red.
    mock_producer = MagicMock()
    mock_producer.__enter__.return_value = mock_producer
    with patch("app.red_team.service.Celery", return_value=mock_producer):
        approved = await client.post(
            f"/api/v1/red-team/reviews/{rid}/approve",
            json={"policy_digest": POLICY, "decision_note": "Approved scoped trace."},
        )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "APPROVED"
    mock_producer.send_task.assert_called_once_with(
        "securelen.red.review",
        args=[rid],
        queue="securelen.red",
        retry=False,
    )

    # Worker executes deterministic trace against signed evidence & import graph.
    service.execute(rid)
    traced = (await client.get(f"/api/v1/red-team/reviews/{rid}")).json()
    assert traced["status"] == "COMPLETED"
    assert traced["verdict"] == "SUSPECTED"
    assert traced["proof_strength"] == "IMPORT_GRAPH_CANDIDATE"
    assert traced["confidence"] is None
    assert traced["evidence_digest"] and len(traced["evidence_digest"]) == 64
    assert len(traced["entry_points"]) == 1
    assert traced["entry_points"][0]["path"] == "routes/api.py"
    assert traced["entry_points"][0]["chain"] == [
        "routes/api.py",
        "services/auth.py",
        "db/query.py",
    ]
    assert traced["entry_points"][0]["source_lines"] == [[3], [11]]
    assert traced["entry_points"][0]["reachability"] == "CANDIDATE_ONLY"

    # Wrong evidence digest is rejected.
    bad_decision = await client.post(
        f"/api/v1/red-team/reviews/{rid}/decision",
        json={
            "verdict": "VERIFIED",
            "evidence_digest": "f" * 64,
            "confidence": 0.9,
            "decision_note": "Attempt with stale digest.",
        },
    )
    assert bad_decision.status_code == 409

    # Valid reviewer decision confirms only the reviewed occurrence.
    decided = await client.post(
        f"/api/v1/red-team/reviews/{rid}/decision",
        json={
            "verdict": "VERIFIED",
            "evidence_digest": traced["evidence_digest"],
            "confidence": 0.85,
            "decision_note": "Confirmed from signed report and import chain.",
        },
    )
    assert decided.status_code == 200, decided.text
    assert decided.json()["verdict"] == "VERIFIED"
    assert decided.json()["confidence"] == 0.85

    with session() as db:
        vuln = db.get(Vulnerability, ids["vulnerability_id"])
        occ = db.get(VulnerabilityOccurrence, ids["occurrence_id"])
        other = db.get(VulnerabilityOccurrence, ids["other_occurrence_id"])
        assert vuln.status == Lifecycle.CONFIRMED
        assert vuln.confidence == 0.85
        assert occ.validation == Validation.CONFIRMED
        assert other.validation == Validation.PENDING
        actions = set(
            db.scalars(
                select(AuditLog.action).where(AuditLog.resource_id == occ.id)
            ).all()
        )
        assert not actions
        review_actions = set(
            db.scalars(
                select(AuditLog.action).where(
                    AuditLog.resource_type == "red_team_review",
                    AuditLog.resource_id == traced["id"],
                )
            ).all()
        )
        assert {
            "red_team.pending_approval",
            "red_team.approved",
            "red_team.running",
            "red_team.completed",
            "red_team.decision",
        }.issubset(review_actions)


@pytest.mark.anyio
@integration
async def test_denial_cancellation_and_cross_user_isolation(client, monkeypatch):
    monkeypatch.setenv("RED_TEAM_ENABLED", "true")
    monkeypatch.setenv("RED_TEAM_POLICY_DIGEST", POLICY)
    owner = await account(client)
    owner_headers = dict(client.headers)
    ids = _seed_finding(owner["email"])

    created = await client.post("/api/v1/red-team/reviews", json=_request_payload(ids))
    rid = created.json()["id"]

    # Another user cannot read, approve, deny, cancel or request against owner's data.
    await account(client)
    assert (await client.get(f"/api/v1/red-team/reviews/{rid}")).status_code == 404
    assert (
        await client.post("/api/v1/red-team/reviews", json=_request_payload(ids))
    ).status_code == 404
    assert (
        await client.post(
            f"/api/v1/red-team/reviews/{rid}/approve", json={"policy_digest": POLICY}
        )
    ).status_code == 404
    assert (
        await client.post(
            f"/api/v1/red-team/reviews/{rid}/deny",
            json={"decision_note": "Foreign denial."},
        )
    ).status_code == 404
    assert (await client.get("/api/v1/red-team/reviews")).json()["total"] == 0

    # Owner denies the pending review: no task dispatched, cannot approve or execute.
    client.headers.clear()
    client.headers.update(owner_headers)
    with patch("app.red_team.service.Celery") as mock_celery:
        denied = await client.post(
            f"/api/v1/red-team/reviews/{rid}/deny",
            json={"decision_note": "Out of current review window."},
        )
    assert denied.status_code == 200
    assert denied.json()["status"] == "DENIED"
    mock_celery.assert_not_called()
    assert (
        await client.post(
            f"/api/v1/red-team/reviews/{rid}/approve", json={"policy_digest": POLICY}
        )
    ).status_code == 409
    service.execute(rid)
    assert (await client.get(f"/api/v1/red-team/reviews/{rid}")).json()[
        "status"
    ] == "DENIED"

    # Cancellation blocks worker execution even after approval.
    second = (
        await client.post(
            "/api/v1/red-team/reviews",
            json=_request_payload(ids, action="EVIDENCE_REVIEW"),
        )
    ).json()["id"]
    with patch("app.red_team.service.Celery") as mock_celery:
        mock_celery.return_value.__enter__.return_value = MagicMock()
        await client.post(
            f"/api/v1/red-team/reviews/{second}/approve", json={"policy_digest": POLICY}
        )
    cancelled = await client.post(
        f"/api/v1/red-team/reviews/{second}/cancel",
        json={"decision_note": "Superseded by newer commit."},
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "CANCELLED"
    service.execute(second)
    assert (await client.get(f"/api/v1/red-team/reviews/{second}")).json()[
        "status"
    ] == "CANCELLED"


@pytest.mark.anyio
@integration
async def test_unsigned_evidence_cannot_be_verified_and_expiry_fails_closed(
    client, monkeypatch
):
    monkeypatch.setenv("RED_TEAM_ENABLED", "true")
    monkeypatch.setenv("RED_TEAM_POLICY_DIGEST", POLICY)
    owner = await account(client)
    ids = _seed_finding(owner["email"], signed=False, with_graph=False)

    created = (
        await client.post("/api/v1/red-team/reviews", json=_request_payload(ids))
    ).json()
    rid = created["id"]
    with patch("app.red_team.service.Celery") as mock_celery:
        mock_celery.return_value.__enter__.return_value = MagicMock()
        await client.post(
            f"/api/v1/red-team/reviews/{rid}/approve", json={"policy_digest": POLICY}
        )
    service.execute(rid)
    traced = (await client.get(f"/api/v1/red-team/reviews/{rid}")).json()
    assert traced["status"] == "COMPLETED"
    assert traced["verdict"] == "INCONCLUSIVE"
    assert traced["proof_strength"] == "STATIC_OBSERVATION"
    assert "unsigned_or_missing_packet" in traced["trace_limitations"]
    assert "import_graph_unavailable" in traced["trace_limitations"]

    # Unsigned/incomplete evidence cannot be promoted to VERIFIED.
    denied_verify = await client.post(
        f"/api/v1/red-team/reviews/{rid}/decision",
        json={
            "verdict": "VERIFIED",
            "evidence_digest": traced["evidence_digest"],
            "confidence": 0.5,
            "decision_note": "Should fail without signed evidence.",
        },
    )
    assert denied_verify.status_code == 409

    # Rejecting an occurrence leaves parent vulnerability status untouched.
    rejected = await client.post(
        f"/api/v1/red-team/reviews/{rid}/decision",
        json={
            "verdict": "REJECTED",
            "evidence_digest": traced["evidence_digest"],
            "decision_note": "Occurrence does not apply.",
        },
    )
    assert rejected.status_code == 200
    with session() as db:
        assert db.get(Vulnerability, ids["vulnerability_id"]).status == Lifecycle.OPEN
        assert (
            db.get(VulnerabilityOccurrence, ids["occurrence_id"]).validation
            == Validation.REJECTED
        )

    # Expired approval fails closed in worker.
    expiring = (
        await client.post(
            "/api/v1/red-team/reviews",
            json=_request_payload(ids, action="EVIDENCE_REVIEW"),
        )
    ).json()["id"]
    with patch("app.red_team.service.Celery") as mock_celery:
        mock_celery.return_value.__enter__.return_value = MagicMock()
        await client.post(
            f"/api/v1/red-team/reviews/{expiring}/approve",
            json={"policy_digest": POLICY},
        )
    with session() as db, db.begin():
        row = db.get(RedTeamReview, expiring)
        row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    service.execute(expiring)
    with session() as db:
        assert db.get(RedTeamReview, expiring).status == "EXPIRED"


@pytest.mark.anyio
@integration
async def test_broker_failure_and_resolved_guard(client, monkeypatch):
    monkeypatch.setenv("RED_TEAM_ENABLED", "true")
    monkeypatch.setenv("RED_TEAM_POLICY_DIGEST", POLICY)
    owner = await account(client)
    ids = _seed_finding(owner["email"], signed=True, with_graph=False)

    created = (
        await client.post(
            "/api/v1/red-team/reviews",
            json=_request_payload(ids, action="EVIDENCE_REVIEW"),
        )
    ).json()["id"]
    with patch("app.red_team.service.Celery", side_effect=OSError("broker down")):
        resp = await client.post(
            f"/api/v1/red-team/reviews/{created}/approve",
            json={"policy_digest": POLICY},
        )
    assert resp.status_code == 200
    assert resp.json()["status"] == "FAILED"
    assert resp.json()["failure"] == "publication_failed"

    # Cannot verify a finding already marked RESOLVED.
    resolved_ids = _seed_finding(
        owner["email"], signed=True, with_graph=False, vuln_status=Lifecycle.RESOLVED
    )
    rid = (
        await client.post(
            "/api/v1/red-team/reviews",
            json=_request_payload(resolved_ids, action="EVIDENCE_REVIEW"),
        )
    ).json()["id"]
    with patch("app.red_team.service.Celery") as mock_celery:
        mock_celery.return_value.__enter__.return_value = MagicMock()
        await client.post(
            f"/api/v1/red-team/reviews/{rid}/approve", json={"policy_digest": POLICY}
        )
    service.execute(rid)
    traced = (await client.get(f"/api/v1/red-team/reviews/{rid}")).json()
    assert traced["proof_strength"] == "SIGNED_EVIDENCE"
    assert (
        await client.post(
            f"/api/v1/red-team/reviews/{rid}/decision",
            json={
                "verdict": "VERIFIED",
                "evidence_digest": traced["evidence_digest"],
                "decision_note": "Must not overwrite RESOLVED.",
            },
        )
    ).status_code == 409
