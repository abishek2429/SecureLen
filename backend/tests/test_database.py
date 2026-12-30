"""Opt-in PostgreSQL integration tests. Never use the configured application DB."""

import os
from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.exc import StaleDataError

from app import models as m
from app.database import get_engine, session
from app.projects import owned

pytestmark = pytest.mark.skipif(
    os.getenv("SECURELEN_TEST_POSTGRES") != "1",
    reason="set SECURELEN_TEST_POSTGRES=1 for disposable Docker database",
)


def test_migration_round_trip(database):
    with session() as db:
        assert db.scalar(text("show timezone")) == "UTC"
    command.check(database)
    command.downgrade(database, "base")
    assert set(inspect(get_engine()).get_table_names()) == {"alembic_version"}
    command.upgrade(database, "head")
    assert set(m.Base.metadata.tables) <= set(inspect(get_engine()).get_table_names())


@pytest.fixture
def db(database):
    with session() as db:
        yield db
        db.rollback()


def add(db, model, **fields):
    row = model(**fields)
    db.add(row)
    db.flush()
    return row


def reject(db, model, **fields):
    with pytest.raises(IntegrityError), db.begin_nested():
        add(db, model, **fields)


now = datetime.now(UTC)


@pytest.fixture
def history(db):
    user = add(
        db, m.User, email="owner@example.invalid", display_name="Owner", status="ACTIVE"
    )
    project = add(db, m.Project, owner=user, name="Test")
    repo = add(
        db,
        m.Repository,
        project=project,
        provider="github",
        github_repository_id=1,
        url="https://example.invalid/test",
        default_branch="Dev",
        status="CONNECTED",
    )
    commits = [
        add(
            db,
            m.Commit,
            repository_id=repo.id,
            sha=c * 40,
            authored_at=now,
            committed_at=now,
        )
        for c in "abc"
    ]
    branch = add(
        db,
        m.RepositoryBranch,
        repository=repo,
        name="Dev",
        latest_commit_id=commits[-1].id,
    )
    return branch, commits


def test_ancestry_and_delivery(db, history):
    branch, (a, b, c) = history
    repo = branch.repository
    assert repo.branches == [branch]
    reject(db, m.RepositoryBranch, repository_id=repo.id, name="Dev")
    for i, parent in enumerate((a, b)):
        add(
            db,
            m.CommitParent,
            repository_id=repo.id,
            commit_id=c.id,
            parent_id=parent.id,
            position=i,
        )
    assert list(
        db.scalars(
            select(m.CommitParent.parent_id)
            .where(m.CommitParent.commit_id == c.id)
            .order_by(m.CommitParent.position)
        )
    ) == [a.id, b.id]
    event = {
        "repository_id": repo.id,
        "provider": "github",
        "delivery_id": "test",
        "event_type": "push",
        "status": "RECEIVED",
    }
    add(db, m.WebhookEvent, **event)
    reject(db, m.WebhookEvent, **event)
    other = add(
        db,
        m.Repository,
        project_id=repo.project_id,
        provider="github",
        github_repository_id=2,
        url="https://example.invalid/other",
        default_branch="Dev",
        status="CONNECTED",
    )
    reject(
        db,
        m.RepositoryBranch,
        repository_id=other.id,
        name="Dev",
        latest_commit_id=a.id,
    )


def scan(db, branch, commit, base=None, status="COMPLETED", coverage="COMPLETE"):
    return add(
        db,
        m.Scan,
        branch_id=branch.id,
        repository_id=branch.repository_id,
        commit_id=commit.id,
        base_commit_id=base.id if base else None,
        scan_type="INCREMENTAL" if base else "FULL",
        status=status,
        trigger="manual",
        started_at=now,
        completed_at=now + timedelta(seconds=5),
        coverage=coverage,
    )


def test_baseline(db, history):
    branch, (a, b, c) = history
    first = scan(db, branch, a)
    branch.baseline_scan_id = first.id
    db.flush()
    assert first.duration == timedelta(seconds=5)
    other = add(
        db, m.RepositoryBranch, repository_id=branch.repository_id, name="other"
    )
    for invalid in (
        scan(db, branch, b, a, status="FAILED"),
        scan(db, branch, b, a, coverage="PARTIAL"),
        scan(db, other, c),
    ):
        with pytest.raises(IntegrityError), db.begin_nested():
            branch.baseline_scan_id = invalid.id
            db.flush()
        assert branch.baseline_scan_id == first.id
    newer = scan(db, branch, c, a)
    with pytest.raises(StaleDataError), db.begin_nested():
        # Simulate another writer advancing the stored version.
        db.execute(
            text("UPDATE repository_branches SET version=version+1 WHERE id=:id"),
            {"id": branch.id},
        )
        branch.baseline_scan_id = newer.id
        db.flush()
    branch.baseline_scan_id = newer.id
    db.flush()
    assert branch.baseline_scan_id == newer.id


def test_scope_and_history(db, history):
    branch, (a, b, _) = history
    full = scan(db, branch, a)
    incremental = scan(db, branch, b, a)
    old, new = [
        add(
            db,
            m.SourceFile,
            commit_id=commit.id,
            path=path,
            language="python",
            content_hash="test",
        )
        for commit, path in [(a, "a.py"), (b, "b.py")]
    ]
    diff = {
        "repository_id": branch.repository_id,
        "commit_id": b.id,
        "base_commit_id": a.id,
    }
    add(
        db,
        m.CodeChange,
        **diff,
        kind="RENAMED",
        previous_path=old.path,
        current_path=new.path,
    )
    add(db, m.CodeChange, **diff, kind="DELETED", previous_path="gone.py")
    sym = add(
        db,
        m.CodeSymbol,
        file_id=new.id,
        name="f",
        qualified_name="b.f",
        symbol_type="function",
        start_line=1,
        end_line=2,
    )
    reject(
        db,
        m.CodeRelationship,
        commit_id=b.id,
        source_file_id=new.id,
        target_file_id=old.id,
        kind="CALLS",
    )
    add(
        db,
        m.ScanTarget,
        scan_id=full.id,
        commit_id=a.id,
        file_id=old.id,
        reason="INITIAL_FULL",
    )
    target = {
        "scan_id": incremental.id,
        "commit_id": b.id,
        "file_id": new.id,
        "symbol_id": sym.id,
        "reason": "DEPENDENCY",
    }
    add(db, m.ScanTarget, **target)
    reject(db, m.ScanTarget, **target)
    reject(db, m.ScanTarget, **(target | {"file_id": old.id}))
    fields = {
        "repository_id": branch.repository_id,
        "branch_id": branch.id,
        "first_scan_id": full.id,
        "last_scan_id": incremental.id,
        "fingerprint": "fixture",
        "category": "test",
        "severity": "INFO",
        "confidence": 0.5,
        "detection_source": "fixture",
        "status": "OPEN",
    }
    finding = add(db, m.Vulnerability, **fields)
    reject(db, m.Vulnerability, **fields)
    for run, file in [(full, old), (incremental, new)]:
        add(
            db,
            m.VulnerabilityOccurrence,
            vulnerability_id=finding.id,
            branch_id=branch.id,
            scan_id=run.id,
            commit_id=run.commit_id,
            file_id=file.id,
            scanner="fixture",
            validation="PENDING",
        )
    finding.status = "RESOLVED"
    db.flush()
    with pytest.raises(IntegrityError), db.begin_nested():
        db.delete(full)
        db.flush()
    rows = db.scalars(
        select(m.VulnerabilityOccurrence).where(
            m.VulnerabilityOccurrence.vulnerability_id == finding.id
        )
    )
    assert {row.file.path for row in rows} == {"a.py", "b.py"}
    add(
        db,
        m.Remediation,
        vulnerability_id=finding.id,
        description="fixture",
        source="fixture",
        verification="PENDING",
    )
    owner = branch.repository.project.owner
    stranger = add(
        db, m.User, email="other@example.invalid", display_name="Other", status="ACTIVE"
    )
    for resource in (m.Repository, m.Scan, m.Vulnerability, m.Remediation):
        assert db.scalar(owned(owner, resource)) is not None
        assert db.scalar(owned(stranger, resource)) is None


def test_upgrade_preserves_existing_records(database):
    command.downgrade(database, "55ee9dfb2a4c")
    with session() as db, db.begin():
        db.execute(
            text("""INSERT INTO users (id,email,display_name,status)
        VALUES (gen_random_uuid(),'legacy@example.invalid','Legacy','ACTIVE')""")
        )
        db.execute(
            text("""INSERT INTO projects (id,owner_id,name)
        SELECT gen_random_uuid(),id,'Legacy' FROM users WHERE email='legacy@example.invalid'""")
        )
    command.upgrade(database, "head")
    with session() as db:
        project = db.scalars(select(m.Project).where(m.Project.name == "Legacy")).one()
        assert project.owner.password_hash is None and project.archived_at is None
        project.name = "uncommitted"
        db.flush()
    with session() as db:
        assert (
            db.scalar(select(m.Project).where(m.Project.name == "Legacy")) is not None
        )


def test_github_migration_retains_scans_and_disconnect(database, db, history):
    from app.github.service import disconnect

    branch, commits = history
    project = branch.repository.project
    project.owner.email = "migration-owner@example.invalid"
    project_id = project.id
    repo_id = branch.repository_id
    prior = scan(db, branch, commits[0])
    branch.baseline_scan_id = prior.id
    scan_id = prior.id
    branch_id = branch.id
    db.commit()
    db.close()
    command.downgrade(database, "96db12ab3100")
    command.upgrade(database, "head")
    owner = db.get(m.Project, project_id).owner
    disconnect(db, owner, repo_id, "migration-test")
    db.expire_all()
    assert db.get(m.RepositoryBranch, branch_id).baseline_scan_id == scan_id
    assert db.get(m.Scan, scan_id).repository_id == repo_id
