from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    StringConstraints,
    model_validator,
)

Name = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=120, pattern=r"^[^\x00-\x1f]+$"
    ),
]
Description = Annotated[str, StringConstraints(max_length=2000, pattern=r"^[^\x00]*$")]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Login(Input):
    email: EmailStr
    password: SecretStr = Field(min_length=12, max_length=256)


class Register(Login):
    display_name: Name


class ProfileUpdate(Input):
    display_name: Name


class Profile(BaseModel):
    id: UUID
    email: str
    display_name: str
    created_at: datetime


class Token(BaseModel):
    session_id: UUID
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    expires_in: int


class ProjectCreate(Input):
    name: Name
    description: Description | None = None


class ProjectUpdate(Input):
    name: Name | None = None
    description: Description | None = None

    @model_validator(mode="after")
    def validate_patch(self):
        if not self.model_fields_set or (
            "name" in self.model_fields_set and self.name is None
        ):
            raise ValueError(
                "Provide an editable field and a non-null name if supplied"
            )
        return self


class ProjectView(BaseModel):
    id: UUID
    name: str
    description: str | None
    created_at: datetime


class Page(BaseModel):
    items: list[ProjectView]
    total: int
    limit: int
    offset: int


class Health(BaseModel):
    status: Literal["ok"] = "ok"


class Error(BaseModel):
    code: str
    message: str
    request_id: str
