"""Session-bound browser flows and encrypted GitHub user credentials."""

import json
import time
from base64 import urlsafe_b64encode
from hashlib import sha256
from secrets import token_urlsafe
from urllib.parse import urlencode
from uuid import UUID

from sqlalchemy import func, select

from app.accounts import digest
from app.enums import Account
from app.github.config import PREFIX
from app.github.provider import Failure
from app.infrastructure import store
from app.models import AuthSession, GitHubIdentity, User

COOKIE = "securelen_github_flow"


def flow_key(state, proof):
    return "securelen:github:" + sha256((state + "." + proof).encode()).hexdigest()


def begin(db, user, access, gh, response, kind):
    session_id = db.scalar(
        select(AuthSession.id).where(
            AuthSession.user_id == user.id,
            AuthSession.access_digest == digest(access),
            AuthSession.revoked_at.is_(None),
        )
    )
    if not session_id:
        raise Failure("invalid_session", 401)
    state, proof = token_urlsafe(32), token_urlsafe(48)
    store().set(
        flow_key(state, proof),
        json.dumps([str(session_id), str(user.id), kind]),
        ex=300,
        nx=True,
    )
    response.set_cookie(
        COOKIE,
        proof,
        httponly=True,
        secure=gh.cfg.callback_url.startswith("https:"),
        samesite="lax",
        path=PREFIX,
        max_age=300,
    )
    if kind == "install":
        return (
            f"https://github.com/apps/{gh.cfg.app_slug}/installations/new?state={state}"
        )
    challenge = urlsafe_b64encode(sha256(proof.encode()).digest()).decode().rstrip("=")
    return "https://github.com/login/oauth/authorize?" + urlencode(
        {
            "client_id": gh.cfg.client_id,
            "state": state,
            "redirect_uri": gh.cfg.callback_url,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
    )


def consume(db, request, gh, kind):
    params = request.query_params
    state = params.get("state", "")
    proof = request.cookies.get(COOKIE, "")
    expected = gh.cfg.callback_url if kind == "oauth" else gh.cfg.setup_url
    if (
        str(request.url).partition("?")[0] != expected
        or len(state) != 43
        or len(proof) != 64
        or len(params) != len(params.multi_items())
    ):
        raise Failure("invalid_state", 400)
    raw = store().getdel(flow_key(state, proof))
    if not raw:
        raise Failure("invalid_state", 400)
    sid, uid, purpose = json.loads(raw)
    user = db.scalar(
        select(User)
        .join(AuthSession)
        .where(
            AuthSession.id == UUID(sid),
            User.id == UUID(uid),
            User.status == Account.ACTIVE,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > func.now(),
        )
    )
    if not user or purpose != kind:
        raise Failure("invalid_state", 400)
    request.state.github_actor = user.id
    if "error" in params:
        raise Failure("github_denied", 403)
    return user, proof


def identity(db, user):
    return db.scalar(
        select(GitHubIdentity)
        .where(GitHubIdentity.user_id == user.id)
        .with_for_update()
    )


def save(row, gh, tokens):
    now = int(time.time())
    if (
        not tokens.get("access_token")
        or not tokens.get("refresh_token")
        or tokens.get("expires_in", 0) <= 60
        or tokens.get("refresh_token_expires_in", 0) <= 60
    ):
        raise Failure("github_expiring_tokens_required", 403)
    row.credentials = gh.config.box.encrypt(
        json.dumps(
            {
                "user": str(row.user_id),
                "id": row.github_id,
                "access": tokens["access_token"],
                "until": now + tokens["expires_in"],
                "refresh": tokens["refresh_token"],
                "end": now + tokens["refresh_token_expires_in"],
            }
        ).encode()
    )


def link(db, user, gh, code, proof):
    if not code or len(code) > 512:
        raise Failure("invalid_state", 400)
    tokens = gh.exchange(
        code=code, code_verifier=proof, redirect_uri=gh.cfg.callback_url
    )
    gid = gh.call("user", tokens["access_token"])["id"]
    row = identity(db, user)
    if (
        not isinstance(gid, int)
        or gid <= 0
        or (row and row.github_id != gid)
        or db.scalar(
            select(GitHubIdentity.id).where(
                GitHubIdentity.github_id == gid, GitHubIdentity.user_id != user.id
            )
        )
    ):
        raise Failure("github_identity_conflict", 409)
    row = row or GitHubIdentity(user_id=user.id, github_id=gid)
    save(row, gh, tokens)
    db.add(row)


def credentials(db, user, gh):
    row = identity(db, user)
    if not row:
        raise Failure("github_not_linked", 403)
    payload = json.loads(gh.config.box.decrypt(row.credentials))
    if (
        payload["user"] != str(user.id)
        or payload["id"] != row.github_id
        or payload["end"] <= time.time()
    ):
        raise Failure("github_refresh_failed", 403)
    token = payload["access"]
    if payload["until"] <= time.time() + 60:
        tokens = gh.exchange(
            grant_type="refresh_token", refresh_token=payload["refresh"]
        )
        token = tokens["access_token"]
        if gh.call("user", token)["id"] != row.github_id:
            raise Failure("github_refresh_failed", 403)
        save(row, gh, tokens)
        db.commit()  # GitHub has invalidated the previous refresh token.
    return row, token
