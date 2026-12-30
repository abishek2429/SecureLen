from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.config import Settings

PREFIX = "/api/v1/integrations/github"


class GitHubSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="GITHUB_",
        env_file=Settings.model_config["env_file"],
        extra="ignore",
        hide_input_in_errors=True,
    )
    enabled: bool = False
    webhook_secret: SecretStr | None = None
    app_id: int = Field(gt=0)
    app_slug: str = Field(pattern="^[a-z0-9-]+$")
    client_id: str = Field(pattern="^[a-zA-Z0-9._-]+$")
    client_secret: SecretStr = Field(min_length=1)
    private_key_file: Path
    encryption_keys: SecretStr
    callback_url: str
    setup_url: str
    frontend_redirect_url: str
    api_version: str = Field(default="2026-03-10", pattern=r"^\d{4}-\d{2}-\d{2}$")
    timeout: float = Field(default=3, gt=0, le=8)


class Configuration:
    def __init__(self, cfg: GitHubSettings, app: Settings):
        self.cfg = cfg
        callback = urlsplit(cfg.callback_url)
        origin = f"{callback.scheme}://{callback.netloc}"
        front = urlsplit(cfg.frontend_redirect_url)
        if (
            not cfg.enabled
            or callback.hostname not in app.allowed_hosts
            or callback.username is not None
            or (
                callback.scheme != "https"
                and not (
                    app.environment == "development"
                    and callback.scheme == "http"
                    and callback.hostname in ("localhost", "127.0.0.1")
                )
            )
            or cfg.callback_url != origin + PREFIX + "/callback"
            or cfg.setup_url != origin + PREFIX + "/installation/callback"
            or f"{front.scheme}://{front.netloc}" not in app.origins
            or front.query
            or front.fragment
            or any(c in cfg.frontend_redirect_url for c in ("\\", "\n", "\r"))
        ):
            raise ValueError("Invalid GitHub configuration")
        self.key = load_pem_private_key(
            cfg.private_key_file.read_bytes(), password=None
        )
        if not isinstance(self.key, RSAPrivateKey) or self.key.key_size < 2048:
            raise ValueError("Invalid signing key")
        self.box = MultiFernet(
            [
                Fernet(k.strip())
                for k in cfg.encryption_keys.get_secret_value().split(",")
            ]
        )


@lru_cache
def configuration():
    try:
        return Configuration(GitHubSettings(), Settings())
    except (ValueError, TypeError, OSError, UnsupportedAlgorithm):
        return None
