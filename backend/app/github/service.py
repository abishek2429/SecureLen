from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app import projects
from app.enums import Account
from app.enums import Connection as State
from app.github.credentials import credentials
from app.github.provider import Failure
from app.github.schemas import Discovered, Head
from app.models import (
    AuditLog,
    GitHubIdentity,
    Project,
    Repository,
    RepositoryBranch,
    User,
)


def audit(db, actor, action, request_id, repo=None):
    db.add(
        AuditLog(
            actor_id=actor,
            action="github." + action,
            resource_type="repository" if repo else "github",
            resource_id=repo.id if repo else actor or UUID(int=0),
            sanitized_metadata={"request_id": request_id},
        )
    )


def revoke_links(db, actor):
    """A failed user credential renewal invalidates every link using it."""
    identity_id = (
        select(GitHubIdentity.id)
        .where(GitHubIdentity.user_id == actor)
        .scalar_subquery()
    )
    rows = db.scalars(
        select(Repository)
        .where(Repository.github_identity_id == identity_id)
        .order_by(Repository.id)
        .with_for_update()
        .options(selectinload(Repository.branches))
    )
    for repo in rows:
        repo.status = State.ACCESS_REVOKED
        for branch in repo.branches:
            branch.monitoring = False


def linked(db, user):
    return (
        db.scalar(select(GitHubIdentity.id).where(GitHubIdentity.user_id == user.id))
        is not None
    )


def local(db, user, repo_id, lock=False):
    query = (
        projects.owned(user, Repository)
        .where(Repository.id == repo_id, Repository.provider == "github")
        .options(selectinload(Repository.branches))
    )
    repo = db.scalar(
        query.with_for_update(of=Repository).execution_options(populate_existing=True)
        if lock
        else query
    )
    if not repo:
        raise projects.MissingProject
    return repo


def listing(db, user, pid, page, size):
    projects.get(db, user, pid)
    rows = db.scalars(
        projects.owned(user, Repository)
        .where(Repository.project_id == pid, Repository.provider == "github")
        .options(selectinload(Repository.branches))
        .order_by(Repository.id)
        .offset((page - 1) * size)
        .limit(size + 1)
    ).all()
    return rows[:size], len(rows) > size


def discover(db, user, gh, page, size, iid=None, q=""):
    _, token = credentials(db, user, gh)
    if iid is None:
        items, more = gh.list_page(
            "user/installations", token, page, size, "installations"
        )
        return [gh.describe_installation(item) for item in items], more
    owner = gh.installation(token, iid)
    items, more = gh.list_page(
        f"user/installations/{iid}/repositories", token, page, size, "repositories"
    )
    active = set(
        db.scalars(
            projects.owned(user, Repository)
            .with_only_columns(
                Repository.github_repository_id, maintain_column_froms=True
            )
            .where(
                Repository.status == State.CONNECTED, Repository.provider == "github"
            )
        )
    )
    return [
        Discovered(**gh.metadata(item).model_dump(), connected=item["id"] in active)
        for item in items
        if item["owner"]["id"] == owner and q.casefold() in item["full_name"].casefold()
    ], more


def observe(repo, head):
    branch = next((b for b in repo.branches if b.name == head.name), None)
    if branch is None:
        branch = RepositoryBranch(name=head.name)
        repo.branches.append(branch)
    branch.observed_sha = head.sha
    branch.monitoring = True
    branch.missing = False


def metadata(repo, meta):
    repo.github_metadata = meta.model_dump(mode="json")
    repo.url = meta.url
    repo.default_branch = meta.default_branch
    repo.verified_at = datetime.now(UTC)
    repo.status = State.CONNECTED


def connect(db, user, gh, pid, data, request_id):
    projects.get(db, user, pid)
    row, token = credentials(db, user, gh)
    iid, rid = data.installation_id, data.github_repository_id
    owner, meta = gh.verify(token, iid, rid)
    head = gh.branch(
        gh.installation_token(iid, rid), meta, data.branch or meta.default_branch
    )
    projects.get(db, user, pid, lock=True)
    repo = db.scalar(
        select(Repository)
        .where(
            Repository.project_id == pid,
            Repository.provider == "github",
            Repository.github_repository_id == rid,
        )
        .with_for_update()
    )
    if not repo:
        repo = Repository(
            project_id=pid,
            provider="github",
            github_repository_id=rid,
            awaiting_initial_assessment=True,
        )
        db.add(repo)
    elif (
        repo.github_owner_id not in (None, owner) and repo.status != State.DISCONNECTED
    ):
        raise Failure("github_transfer", 409)
    if repo.connected_at is None or repo.status == State.DISCONNECTED:
        repo.connected_at = datetime.now(UTC)
        repo.awaiting_initial_assessment = True
    repo.github_identity_id = row.id
    repo.github_owner_id = owner
    repo.installation_id = iid
    repo.disconnected_at = None
    metadata(repo, meta)
    observe(repo, head)
    db.flush()
    audit(db, user.id, "installation_associated", request_id, repo)
    audit(db, user.id, "connected", request_id, repo)
    from app.sync.jobs import publish, schedule

    branch = next(b for b in repo.branches if b.name == head.name)
    job, send = schedule(
        db,
        user,
        repo,
        branch,
        head.sha,
        "INITIAL" if not branch.latest_commit_id else "FETCH",
        "CONNECT",
        request_id,
    )
    db.commit()
    if send:
        publish(db, job)
    return repo, job


def disconnect(db, user, rid, request_id):
    repo = local(db, user, rid, True)
    for branch in repo.branches:
        branch.monitoring = False
    repo.installation_id = None
    repo.github_identity_id = None
    repo.disconnected_at = repo.disconnected_at or datetime.now(UTC)
    repo.status = State.DISCONNECTED
    repo.awaiting_initial_assessment = False
    audit(db, user.id, "disconnected", request_id, repo)
    db.commit()


def operate(db, user, gh, rid, request_id, *, monitor=None, pagination=None):
    repo = local(db, user, rid)
    if not repo.installation_id or repo.status == State.DISCONNECTED:
        raise Failure("github_disconnected", 409)
    if monitor is not None and not monitor.enabled:
        repo = local(db, user, rid, True)
        branch = next((b for b in repo.branches if b.name == monitor.branch), None)
        if not branch:
            raise Failure("branch_missing", 404)
        branch.monitoring = False
        audit(db, user.id, "monitoring_disabled", request_id, repo)
        db.commit()
        return repo
    iid, external = repo.installation_id, repo.github_repository_id
    try:
        row, token = credentials(db, user, gh)
        if repo.github_identity_id != row.id:
            raise Failure("github_denied", 403)
        owner, meta = gh.verify(token, iid, external)
        if owner != repo.github_owner_id:
            raise Failure("github_transfer", 403)
        scoped = gh.installation_token(iid, external)
        heads = []
        if pagination:
            items, more = gh.list_page(
                f"repos/{meta.full_name}/branches", scoped, *pagination
            )
            heads = [Head(name=i["name"], sha=i["commit"]["sha"]) for i in items]
        else:
            name = monitor.branch if monitor else meta.default_branch
            heads = [gh.branch(scoped, meta, name)]
    except Failure as exc:
        repo = local(db, user, rid, True)
        if repo.installation_id == iid:
            if exc.code == "branch_missing":
                for b in repo.branches:
                    if b.name == name:
                        b.monitoring = False
                        b.missing = True
            elif exc.status in (403, 404):
                repo.status = {
                    "github_suspended": State.INSTALLATION_SUSPENDED,
                    "github_missing": State.REPOSITORY_UNAVAILABLE,
                }.get(exc.code, State.ACCESS_REVOKED)
                for b in repo.branches:
                    b.monitoring = False
            audit(db, user.id, exc.code, request_id, repo)
            db.commit()
        raise
    repo = local(db, user, rid, True)
    if repo.installation_id != iid or repo.github_identity_id != row.id:
        raise Failure("github_disconnected", 409)
    metadata(repo, meta)
    if monitor:
        observe(repo, heads[0])
        audit(db, user.id, "monitoring_enabled", request_id, repo)
    else:
        for head in heads:
            for b in repo.branches:
                if b.name == head.name:
                    head.monitoring = b.monitoring
                    if b.monitoring:
                        b.observed_sha = head.sha
    db.commit()
    return (heads, more) if pagination else repo


def active_connections():
    """Require active local authority for monitored GitHub branches."""
    return (
        select(Repository, RepositoryBranch, User)
        .join_from(Repository, RepositoryBranch)
        .join_from(Repository, Project)
        .join_from(Project, User)
        .join_from(Repository, GitHubIdentity)
        .where(
            Repository.provider == "github",
            Repository.status == State.CONNECTED,
            Repository.connected_at.is_not(None),
            Project.archived_at.is_(None),
            User.status == Account.ACTIVE,
            GitHubIdentity.user_id == User.id,
            RepositoryBranch.monitoring.is_(True),
        )
    )
