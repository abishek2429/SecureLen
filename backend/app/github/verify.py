"""Operator-only, read-only checks for a designated GitHub App test deployment."""

import argparse
import re
from urllib.parse import urlsplit
from uuid import UUID

from sqlalchemy import text

from app.config import Settings
from app.database import session
from app.enums import Processing
from app.github.config import PREFIX, configuration
from app.github.provider import Failure, GitHub
from app.github.service import active_connections
from app.github.webhooks import ZERO, branch_name
from app.models import (
    Commit,
    Repository,
    RepositoryBranch,
    RepositorySnapshot,
    SynchronizationJob,
    User,
    WebhookDispatch,
    WebhookEvent,
)


class Unverified(Exception):
    """Only fixed, non-sensitive messages may cross the CLI boundary."""


def check_registration(gh: GitHub, expected_url: str):
    """Only fixed GitHub API routes are contacted. Never follow a webhook URL."""
    token = gh.app_jwt()
    app = gh.call("app", token)
    if (app["id"], app["slug"], app["client_id"]) != (
        gh.cfg.app_id,
        gh.cfg.app_slug,
        gh.cfg.client_id,
    ):
        raise Unverified("GitHub App identity mismatch")
    if (
        app["permissions"] != {"metadata": "read", "contents": "read"}
        or not isinstance(app["events"], list)
        or "push" not in app["events"]
    ):
        raise Unverified("Check read-only permissions and push subscription")
    hook = gh.call("app/hook/config", token)
    if (
        hook.get("url") != expected_url
        or hook.get("content_type") != "json"
        or str(hook.get("insecure_ssl")) != "0"
        or not hook.get("secret")
    ):
        raise Unverified("Check webhook URL, JSON, secret and certificate verification")


def check_delivery(
    gh: GitHub, guid: UUID, repo_id: int, installation_id: int, replay: bool
):
    # Use the summary endpoint only. Individual deliveries include raw payloads.
    rows = gh.call("app/hook/deliveries", gh.app_jwt(), params={"per_page": 100})
    if not isinstance(rows, list):
        raise Unverified("Unexpected GitHub delivery response")
    matching = [
        row
        for row in rows
        if row.get("guid") == str(guid)
        and row.get("repository_id") == repo_id
        and row.get("installation_id") == installation_id
        and row.get("event") == "push"
        and row.get("status_code") == 202
    ]
    if not any(row.get("redelivery") is False for row in matching):
        raise Unverified("Original push with HTTP 202 absent from recent deliveries")
    if replay and not any(row.get("redelivery") is True for row in matching):
        raise Unverified("Redelivery with HTTP 202 absent from recent deliveries")


def receipt(connection: UUID, guid: UUID, branch: str, sha: str) -> tuple[int, int]:
    """Require a completed PUSH for the current grant and an exact available snapshot."""
    dispatch, job = WebhookDispatch, SynchronizationJob
    query = (
        active_connections()
        .join_from(
            RepositoryBranch, dispatch, dispatch.branch_id == RepositoryBranch.id
        )
        .join_from(dispatch, WebhookEvent, WebhookEvent.id == dispatch.event_id)
        .join_from(dispatch, job, job.id == dispatch.job_id)
        .join_from(
            RepositoryBranch, Commit, Commit.id == RepositoryBranch.latest_commit_id
        )
        .join_from(
            Commit, RepositorySnapshot, RepositorySnapshot.commit_id == Commit.id
        )
        .where(
            Repository.id == connection,
            RepositoryBranch.name == branch,
            RepositoryBranch.missing.is_(False),
            RepositoryBranch.observed_sha == sha,
            WebhookEvent.provider == "github",
            WebhookEvent.event_type == "push",
            WebhookEvent.delivery_id == str(guid),
            WebhookEvent.body_digest.is_not(None),
            WebhookEvent.status == Processing.PROCESSED,
            dispatch.repository_id == connection,
            dispatch.installation_id == Repository.installation_id,
            dispatch.connected_at == Repository.connected_at,
            dispatch.target_sha == sha,
            dispatch.status == Processing.PROCESSED,
            job.actor_id == User.id,
            job.repository_id == connection,
            job.branch_id == RepositoryBranch.id,
            job.trigger == "PUSH",
            job.status == "COMPLETED",
            job.requested_sha == sha,
            job.resolved_sha == sha,
            Commit.repository_id == connection,
            Commit.sha == sha,
            RepositorySnapshot.repository_id == connection,
            RepositorySnapshot.sha == sha,
            RepositorySnapshot.status == "AVAILABLE",
        )
        .with_only_columns(Repository.github_repository_id, Repository.installation_id)
    )
    with session() as db, db.begin():
        db.execute(text("SET TRANSACTION READ ONLY"))
        row = db.execute(query).one_or_none()
    if not row:
        raise Unverified("No completed matching push at the current synchronized head")
    return row[0], row[1]


def run(args):
    cfg = configuration()
    if cfg is None:
        raise Unverified("GitHub App disabled or invalid settings")
    secret = cfg.cfg.webhook_secret
    if not secret or len(secret.get_secret_value().strip()) < 32:
        raise Unverified(
            "Configure a dedicated webhook secret of at least 32 characters"
        )
    if (
        secret == cfg.cfg.client_secret
        or secret.get_secret_value()
        in cfg.cfg.encryption_keys.get_secret_value().split(",")
    ):
        raise Unverified("Use separate credentials for webhook signing")
    if args.command == "local":
        return "Local settings loaded. No network or delivery check performed."
    url = urlsplit(args.webhook)
    if (
        url.scheme != "https"
        or url.hostname not in Settings().allowed_hosts
        or url.username is not None
        or url.port == 0
        or args.webhook != f"https://{url.netloc}{PREFIX}/webhook"
    ):
        raise Unverified("Expected exact HTTPS webhook URL on an allowed host")
    if args.command == "push":
        if not re.fullmatch("[0-9a-f]{40}", args.sha) or args.sha == ZERO:
            raise Unverified("Expected a non-deletion target SHA")
        branch = branch_name.validate_python(args.branch)
        ids = receipt(args.connection, args.delivery, branch, args.sha)
    gh = GitHub(cfg)
    try:
        check_registration(gh, args.webhook)
        if args.command == "app":
            return "App identity, permissions, push subscription and hook configuration matched."
        check_delivery(gh, args.delivery, *ids, args.redelivered)
        return (
            "GitHub delivery and synchronized snapshot matched."
            if not args.redelivered
            else "Original and redelivered push matched one completed dispatch and snapshot."
        )
    finally:
        gh.client.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="command", required=True)
    actions.add_parser("local", help="Check local configuration offline")
    app = actions.add_parser(
        "app", help="Read App and webhook configuration from GitHub"
    )
    push = actions.add_parser(
        "push", help="Match a GitHub push to local synchronization"
    )
    for action in (app, push):
        action.add_argument(
            "--webhook", required=True, help="Expected public webhook URL"
        )
    push.add_argument(
        "--connection", type=UUID, required=True, help="SecureLen repository UUID"
    )
    push.add_argument(
        "--delivery", type=UUID, required=True, help="GitHub delivery GUID"
    )
    push.add_argument("--branch", required=True)
    push.add_argument("--sha", required=True)
    push.add_argument("--redelivered", action="store_true")
    args = parser.parse_args(argv)
    try:
        print(run(args))
    except Unverified as error:
        parser.exit(1, f"Unverified. {error}.\n")
    except Failure as error:
        parser.exit(1, f"Unverified. GitHub request failed ({error.status}).\n")
    except Exception:  # noqa: BLE001 - never print configuration or provider payloads
        parser.exit(
            1, "Unverified. Check input, database access and provider response.\n"
        )


if __name__ == "__main__":
    main()
