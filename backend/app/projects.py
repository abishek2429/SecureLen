from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import (
    DynamicAssessment,
    Project,
    RedTeamReview,
    Remediation,
    Repository,
    Scan,
    User,
    Vulnerability,
)
from app.schemas import ProjectCreate, ProjectUpdate


class MissingProject(Exception):
    pass


def owned(user: User, resource=Project):
    """All supported descendants inherit the active project's access policy."""
    query = select(resource)
    if resource is Remediation:
        query = (
            query.join(Vulnerability)
            .join(Repository, Vulnerability.repository_id == Repository.id)
            .join(Project)
        )
    elif resource in (Scan, Vulnerability, RedTeamReview, DynamicAssessment):
        query = query.join(Repository, resource.repository_id == Repository.id).join(
            Project
        )
    elif resource is Repository:
        query = query.join(Project)
    elif resource is not Project:
        raise ValueError("Unsupported ownership path")
    return query.where(Project.owner_id == user.id, Project.archived_at.is_(None))


def create(db: Session, user: User, data: ProjectCreate):
    project = Project(owner_id=user.id, name=data.name, description=data.description)
    db.add(project)
    db.commit()
    return project


def page(db: Session, user: User, limit: int, offset: int):
    query = owned(user)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(
        query.order_by(Project.created_at.desc(), Project.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def get(db: Session, user: User, project_id: UUID, *, lock=False):
    query = owned(user).where(Project.id == project_id)
    project = db.scalar(query.with_for_update() if lock else query)
    if project is None:
        raise MissingProject
    return project


def update(db: Session, user: User, project_id: UUID, data: ProjectUpdate):
    project = get(db, user, project_id, lock=True)
    if data.name is not None:
        project.name = data.name
    if "description" in data.model_fields_set:
        project.description = data.description
    db.commit()
    return project


def archive(db: Session, user: User, project_id: UUID):
    get(db, user, project_id, lock=True).archived_at = datetime.now(UTC)
    db.commit()
