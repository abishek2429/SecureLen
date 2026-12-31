"""PostgreSQL integration tests for tenant-isolated reports and dependency graphs."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from helpers import account
from sqlalchemy import select
from test_github import integration

from app.database import session
from app.enums import Connection, Coverage, Lifecycle, ScanStatus, Severity
from app.graph.analysis import VERSION as GRAPH_VERSION
from app.models import (
    CodeRelationship,
    Commit,
    ImportGraph,
    Project,
    Repository,
    RepositoryBranch,
    Scan,
    SourceFile,
    User,
    Vulnerability,
)

pytestmark = [pytest.mark.anyio, integration]


def _seed_report_data(email):
    now = datetime.now(UTC)
    with session() as db, db.begin():
        user = db.scalar(select(User).where(User.email == email))
        project = Project(owner_id=user.id, name="Report-" + uuid4().hex[:8])
        db.add(project)
        db.flush()
        repo = Repository(
            project_id=project.id,
            provider="github",
            github_repository_id=int.from_bytes(uuid4().bytes[:4], "big") or 1,
            url="https://example.invalid/report",
            default_branch="Dev",
            status=Connection.CONNECTED,
            connected_at=now,
        )
        db.add(repo)
        db.flush()
        c1 = Commit(
            repository_id=repo.id,
            sha="a" * 40,
            authored_at=now - timedelta(minutes=10),
            committed_at=now - timedelta(minutes=10),
        )
        c2 = Commit(
            repository_id=repo.id,
            sha="b" * 40,
            authored_at=now,
            committed_at=now,
        )
        db.add_all([c1, c2])
        db.flush()
        branch = RepositoryBranch(
            repository_id=repo.id,
            name="Dev",
            latest_commit_id=c2.id,
            observed_sha="c" * 40,
            monitoring=True,
        )
        db.add(branch)
        db.flush()
        s_full = Scan(
            repository_id=repo.id,
            branch_id=branch.id,
            commit_id=c1.id,
            scan_type="FULL",
            status=ScanStatus.COMPLETED,
            trigger="INITIAL",
            started_at=now - timedelta(minutes=10),
            completed_at=now - timedelta(minutes=9),
            coverage=Coverage.COMPLETE,
            coverage_details={"tools": {"semgrep": {"confirmed": 10, "carried": 0}}},
        )
        s_inc = Scan(
            repository_id=repo.id,
            branch_id=branch.id,
            commit_id=c2.id,
            base_commit_id=c1.id,
            scan_type="INCREMENTAL",
            status=ScanStatus.COMPLETED,
            trigger="PUSH",
            started_at=now - timedelta(minutes=5),
            completed_at=now - timedelta(minutes=4),
            coverage=Coverage.COMPLETE,
            coverage_details={"tools": {"semgrep": {"confirmed": 2, "carried": 8}}},
        )
        db.add_all([s_full, s_inc])
        db.flush()
        branch.baseline_scan_id = s_inc.id
        db.add(
            Vulnerability(
                repository_id=repo.id,
                branch_id=branch.id,
                fingerprint="1" * 64,
                category="sql-injection",
                severity=Severity.HIGH,
                detection_source="semgrep",
                first_scan_id=s_full.id,
                last_scan_id=s_inc.id,
                status=Lifecycle.OPEN,
            )
        )
        db.add(
            Vulnerability(
                repository_id=repo.id,
                branch_id=branch.id,
                fingerprint="2" * 64,
                category="secret-rule",
                severity=None,
                detection_source="gitleaks",
                first_scan_id=s_full.id,
                last_scan_id=s_full.id,
                status=Lifecycle.CONFIRMED,
            )
        )
        f_a = SourceFile(
            commit_id=c2.id, path="app.py", language="python", content_hash="3" * 64
        )
        f_b = SourceFile(
            commit_id=c2.id, path="db.py", language="python", content_hash="4" * 64
        )
        db.add_all([f_a, f_b])
        db.flush()
        graph = ImportGraph(
            commit_id=c2.id,
            extractor=GRAPH_VERSION,
            digest="5" * 64,
            parsed=2,
            gaps={"dynamic_import": 1},
        )
        db.add(graph)
        db.flush()
        db.add(
            CodeRelationship(
                commit_id=c2.id,
                graph_id=graph.id,
                source_file_id=f_a.id,
                target_file_id=f_b.id,
                kind="IMPORTS",
                source_line=4,
            )
        )
        return repo.id, branch.id


async def test_report_summary_dependencies_and_isolation(client):
    owner = await account(client)
    owner_headers = dict(client.headers)
    repo_id, branch_id = _seed_report_data(owner["email"])

    # Cross-user access returns 404.
    await account(client)
    assert (
        await client.get(f"/api/v1/reports/repositories/{repo_id}/summary")
    ).status_code == 404
    assert (
        await client.get(f"/api/v1/reports/repositories/{repo_id}/dependencies")
    ).status_code == 404

    client.headers.clear()
    client.headers.update(owner_headers)
    report = (
        await client.get(f"/api/v1/reports/repositories/{repo_id}/summary")
    ).json()
    assert report["comparison"]["full"]["confirmed_units"] == 10
    assert report["comparison"]["incremental"]["confirmed_units"] == 2
    assert report["comparison"]["incremental"]["carried_units"] == 8
    assert report["findings"]["total"] == 2
    assert report["findings"]["by_severity"]["HIGH"] == 1
    assert report["findings"]["severity_unknown"] == 1
    assert report["branches"][0]["stale"] is True
    assert report["dynamic_assessments"]["live_execution_status"] == "deferred"

    deps = (
        await client.get(
            f"/api/v1/reports/repositories/{repo_id}/dependencies",
            params={"branch_id": str(branch_id)},
        )
    ).json()
    assert deps["available"] is True
    assert len(deps["nodes"]) == 2
    assert deps["edges"] == [{"source": "app.py", "target": "db.py", "line": 4}]
    assert deps["gaps"] == {"dynamic_import": 1}
