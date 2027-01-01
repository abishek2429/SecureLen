import logging
import re
from pathlib import Path
from typing import Literal

from pydantic import AnyHttpUrl, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[2] / ".env",
        extra="ignore",
        hide_input_in_errors=True,
    )
    environment: Literal["development", "production"] = "development"
    docs_enabled: bool | None = None
    allowed_hosts: list[str] = ["localhost", "127.0.0.1"]
    origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]
    redis_password: SecretStr | None = None
    redis_host: str = "127.0.0.1"
    redis_port: int = 6379
    auth_limit: int = Field(default=20, gt=0)
    task_timeout: int = Field(default=120, ge=10)
    assessment_continuous: bool = False
    assessment_full_refresh_days: int = Field(default=7, ge=1, le=90)
    assessment_public_key: str = ""
    assessment_policy_digest: str = ""
    assessment_file_local_policy_digest: str = ""
    assessment_inbox: str = ""
    red_team_enabled: bool = False
    red_team_policy_digest: str = ""
    red_team_max_ttl_minutes: int = Field(default=60, ge=1, le=1440)
    red_team_max_hops: int = Field(default=6, ge=1, le=16)
    ai_remediation_enabled: bool = False
    ai_data_policy_digest: str = ""
    dynamic_import_enabled: bool = False
    dynamic_policy_digest: str = ""
    dynamic_allowed_origins: list[str] = []
    dynamic_max_window_minutes: int = Field(default=60, ge=1, le=1440)

    @model_validator(mode="after")
    def validate_origins(self):
        if self.environment == "production":
            if not self.allowed_hosts or not self.origins:
                raise ValueError("Production requires explicit hosts and origins")
            for host in self.allowed_hosts:
                if len(host) > 253 or any(
                    not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                    for part in host.split(".")
                ):
                    raise ValueError("Use lowercase hostnames without ports")
        if any("*" in host for host in self.allowed_hosts):
            raise ValueError("Explicit hosts required")
        for origin in self.origins:
            url = AnyHttpUrl(origin)
            if (
                "*" in origin
                or url.username
                or url.password
                or str(url) != origin + "/"
                or url.path != "/"
            ):
                raise ValueError("Use explicit canonical origins")
            if self.environment == "production" and url.scheme != "https":
                raise ValueError("HTTPS required")
        return self

    postgres_password: SecretStr | None = None
    postgres_user: str = "postgres"
    postgres_host: str = "127.0.0.1"
    postgres_port: int = 5432
    postgres_db: str = "securelen"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"


def configure_logging(settings: Settings) -> None:
    # The structured route logger replaces raw request-target access logs.
    logging.getLogger("uvicorn.access").disabled = True
    # Outbound library logs include private GitHub repository paths.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    logging.basicConfig(
        level=settings.log_level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("app").setLevel(settings.log_level)
