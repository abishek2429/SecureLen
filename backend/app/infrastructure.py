from functools import lru_cache
from urllib.parse import quote

from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy import text

from app.config import Settings
from app.database import get_engine


def redis_url(cfg: Settings) -> str:
    if not cfg.redis_password:
        raise ConnectionError("Redis configuration required")
    password = quote(cfg.redis_password.get_secret_value(), safe="")
    return f"redis://:{password}@{cfg.redis_host}:{cfg.redis_port}/0"


@lru_cache
def store():
    return Redis.from_url(
        redis_url(Settings()),
        socket_timeout=1,
        socket_connect_timeout=1,
        retry=Retry(NoBackoff(), 0),
    )


def check_dependencies():
    with get_engine().connect() as connection:
        connection.execute(text("SELECT access_digest FROM auth_sessions LIMIT 0"))
    return store().ping()


def retry_after(client: str, limit: int) -> int:
    # A fixed window with atomic initialization and expiration across workers.
    return store().eval(
        """
        local count = redis.call('INCR', KEYS[1])
        if count == 1 then redis.call('EXPIRE', KEYS[1], 60) end
        if count <= tonumber(ARGV[1]) then return 0 end
        return math.max(1, math.ceil(redis.call('PTTL', KEYS[1]) / 1000))
    """,
        1,
        "securelen:auth:" + client,
        limit,
    )


def allowed(client: str, limit: int) -> bool:
    return retry_after(client, limit) == 0
