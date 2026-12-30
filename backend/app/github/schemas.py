from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, Field, StrictBool, field_validator

from app.enums import Connection
from app.schemas import Input

ExternalID = Annotated[int, Field(gt=0, le=9223372036854775807)]
BranchName = Annotated[
    str, Field(min_length=1, max_length=255, pattern=r"^[^\x00-\x20\\?*:\[~^]+$")
]


class Status(BaseModel):
    available: bool
    linked: bool


class Redirect(BaseModel):
    url: str


class Installation(BaseModel):
    id: ExternalID
    account: str
    suspended: bool


class Metadata(BaseModel):
    id: ExternalID
    owner: str = Field(pattern=r"^[a-zA-Z0-9-]+$")
    name: str = Field(pattern=r"^[a-zA-Z0-9_.-]+$")
    full_name: str
    description: str | None
    url: str
    visibility: Literal["public", "private", "internal"]
    default_branch: str
    language: str | None
    archived: bool
    fork: bool
    updated_at: datetime


class Discovered(Metadata):
    connected: bool


class Connect(Input):
    installation_id: ExternalID
    github_repository_id: ExternalID
    confirm_authority: Literal[True]
    branch: BranchName | None = None

    @field_validator("confirm_authority", mode="before")
    @classmethod
    def explicit_confirmation(cls, value):
        if value is not True:
            raise ValueError("Explicit confirmation required")
        return value


class Monitor(Input):
    branch: BranchName
    enabled: StrictBool


class Head(BaseModel):
    name: BranchName
    sha: str = Field(pattern=r"^([a-f0-9]{40}|[a-f0-9]{64})$")
    monitoring: bool = False


class LocalBranch(BaseModel):
    name: str
    monitoring: bool
    observed_sha: str | None
    missing: bool


class Link(BaseModel):
    id: UUID
    project_id: UUID
    github_repository_id: int
    installation_id: int | None
    status: Connection
    awaiting_initial_assessment: bool
    connected_at: datetime | None
    verified_at: datetime | None
    disconnected_at: datetime | None
    github_metadata: Metadata | None
    branches: list[LocalBranch]


class Page[T](BaseModel):
    items: list[T]
    page: int
    per_page: int
    has_more: bool


class ConnectedLink(Link):
    synchronization_job_id: UUID | None
    synchronization_status: str
