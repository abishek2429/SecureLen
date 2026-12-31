"""Print private review metadata on an authorized operator terminal."""

import argparse
import json
from dataclasses import asdict
from uuid import UUID

from app.github.provider import Failure
from app.impact.service import review
from app.sync.storage import SyncError


def main():
    cli = argparse.ArgumentParser(
        description="Compare trusted and synchronized revisions"
    )
    cli.add_argument("branch_id", type=UUID)
    args = cli.parse_args()
    try:
        print(json.dumps(review(args.branch_id), default=asdict, sort_keys=True))
    except SyncError as exc:
        cli.error(exc.code)
    except Failure:
        cli.error("github_verification_failed")
    except Exception:  # noqa: BLE001 - never expose provider or database details
        cli.error("comparison_unavailable")


if __name__ == "__main__":
    main()
