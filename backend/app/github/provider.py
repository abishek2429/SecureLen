"""Fixed-origin, non-redirecting GitHub REST transport."""

import json
import time
from datetime import UTC, datetime
from urllib.parse import quote

import httpx
import jwt

from app.github.config import Configuration
from app.github.schemas import Head, Installation, Metadata


class Failure(Exception):
    def __init__(self, code="github_unavailable", status=503, retry=None):
        self.code = code
        self.status = status
        self.retry = retry


class GitHub:
    def __init__(self, config: Configuration, transport=None):
        self.config = config
        self.cfg = config.cfg
        self.deadline = time.monotonic() + 9
        self.client = httpx.Client(
            transport=transport, follow_redirects=False, trust_env=False
        )
        self.tokens = {}

    def app_jwt(self):
        now = int(time.time())
        return jwt.encode(
            {"iat": now - 60, "exp": now + 480, "iss": self.cfg.client_id},
            self.config.key,
            algorithm="RS256",
        )

    def call(self, path, token=None, *, params=None, data=None, oauth=False):
        headers = {
            "Accept": "application/json" if oauth else "application/vnd.github+json"
        }
        if token:
            headers.update(
                {
                    "Authorization": "Bearer " + token,
                    "X-GitHub-Api-Version": self.cfg.api_version,
                }
            )
        url = (
            "https://github.com/login/oauth/access_token"
            if oauth
            else "https://api.github.com/" + path
        )
        for attempt in range(3):
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise Failure()
            try:
                with self.client.stream(
                    "GET" if data is None else "POST",
                    url,
                    headers=headers,
                    params=params,
                    json=data,
                    timeout=min(self.cfg.timeout, remaining),
                ) as response:
                    code = response.status_code
                    if (
                        code == 429
                        or code == 403
                        and (
                            response.headers.get("retry-after")
                            or response.headers.get("x-ratelimit-remaining") == "0"
                        )
                    ):
                        delay = response.headers.get("retry-after")
                        reset = response.headers.get("x-ratelimit-reset", "")
                        raise Failure(
                            "github_rate_limit",
                            429,
                            int(delay)
                            if delay and delay.isdigit()
                            else max(1, int(reset) - int(time.time()))
                            if reset.isdigit()
                            else 60,
                        )
                    if code == 401 and path.startswith("app/"):
                        raise Failure("github_app_authentication")
                    if code == 401:
                        raise Failure("github_revoked", 403)
                    if code == 404:
                        raise Failure("github_missing", 404)
                    if code < 500 and not 200 <= code < 300:
                        if (
                            code == 403
                            and b"secondary rate limit"
                            in next(response.iter_bytes(chunk_size=8192), b"").lower()
                        ):
                            raise Failure("github_rate_limit", 429, 60)
                        raise Failure("github_denied", 403)
                    if code < 300:
                        body = bytearray()
                        for part in response.iter_bytes():
                            if (
                                len(body) + len(part) > 4_000_000
                                or time.monotonic() > self.deadline
                            ):
                                raise Failure()
                            body.extend(part)

                        result = json.loads(body)
                        if oauth and "error" in result:
                            if "refresh_token" in data:
                                raise Failure("github_refresh_failed", 403)
                            raise Failure("github_code_rejected", 403)
                        return result
                    if response.headers.get("retry-after"):
                        raise Failure(retry=response.headers["retry-after"])
            except httpx.TransportError:
                pass
            if data is not None or attempt == 2:
                raise Failure()
            time.sleep(0.1 * 2**attempt)

    def exchange(self, **fields):
        return self.call(
            "",
            oauth=True,
            data={
                "client_id": self.cfg.client_id,
                "client_secret": self.cfg.client_secret.get_secret_value(),
                **fields,
            },
        )

    def installation_token(self, installation, repo):
        key = (installation, repo)
        now = datetime.now(UTC)
        cached = self.tokens.get(key)
        if cached and (cached[1] - now).total_seconds() > 60:
            return cached[0]
        permissions = {"contents": "read", "metadata": "read"}
        data = self.call(
            f"app/installations/{installation}/access_tokens",
            self.app_jwt(),
            data={"repository_ids": [repo], "permissions": permissions},
        )
        expiry = datetime.fromisoformat(data["expires_at"])
        if (
            (expiry - now).total_seconds() <= 60
            or data["permissions"] != permissions
            or [r["id"] for r in data["repositories"]] != [repo]
        ):
            raise Failure("github_scope", 403)
        self.tokens[key] = (data["token"], expiry)
        return data["token"]

    def list_page(self, path, token, page, size, field=None):
        result = self.call(path, token, params={"page": page, "per_page": size})
        if field:
            return result[field], result["total_count"] > page * size
        return result, len(result) == size

    def find(self, path, token, field, identifier):
        for page in range(1, 51):
            rows, more = self.list_page(path, token, page, 100, field)
            for item in rows:
                if item["id"] == identifier:
                    return item
            if not more:
                raise Failure("github_denied", 403)
        raise Failure("github_pagination_limit")

    def describe_installation(self, item):
        if item["app_id"] != self.cfg.app_id or item["account"]["type"] not in (
            "User",
            "Organization",
        ):
            raise Failure("github_denied", 403)
        return Installation(
            id=item["id"],
            account=item["account"]["login"],
            suspended=item["suspended_at"] is not None,
        )

    def installation(self, token, iid):
        selected = self.find("user/installations", token, "installations", iid)
        actual = self.call(f"app/installations/{iid}", self.app_jwt())
        if actual["id"] != iid or selected["account"]["id"] != actual["account"]["id"]:
            raise Failure("github_denied", 403)
        if (
            self.describe_installation(selected).suspended
            or self.describe_installation(actual).suspended
        ):
            raise Failure("github_suspended", 403)
        return actual["account"]["id"]

    def metadata(self, item):
        owner = item["owner"]["login"]
        full = f"{owner}/{item['name']}"
        if full != item["full_name"] or item["name"] in (".", ".."):
            raise Failure()
        return Metadata(**{**item, "owner": owner, "url": "https://github.com/" + full})

    def verify(self, token, iid, rid):
        owner = self.installation(token, iid)
        selected = self.find(
            f"user/installations/{iid}/repositories", token, "repositories", rid
        )
        name = self.metadata(selected).full_name
        item = self.call("repos/" + name, token)
        if (
            item["id"] != rid
            or item["owner"]["id"] != owner
            or item.get("permissions", {}).get("admin") is not True
        ):
            raise Failure("github_denied", 403)
        return owner, self.metadata(item)

    def branch(self, token, meta, name):
        if any(segment in ("", ".", "..") for segment in name.split("/")):
            raise Failure("branch_missing", 404)
        try:
            item = self.call(
                f"repos/{meta.full_name}/branches/" + quote(name, safe=""), token
            )
        except Failure as exc:
            if exc.status == 404:
                raise Failure("branch_missing", 404) from None
            raise
        if item["name"] != name:
            raise Failure("branch_missing", 404)
        return Head(name=name, sha=item["commit"]["sha"])
