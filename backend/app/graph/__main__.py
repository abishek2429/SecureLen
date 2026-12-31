"""Run from a trusted operations environment with the synchronization configuration."""

import argparse
import json
from uuid import UUID

from app.github.provider import Failure
from app.graph.service import VERSION, prepare
from app.sync.storage import SyncError


def main():
    cli = argparse.ArgumentParser(
        description="Prepare synchronized and baseline import graphs"
    )
    cli.add_argument("branch_id", type=UUID)
    cli.add_argument("--dependents", metavar="PATH")
    cli.add_argument("--direct", action="store_true")
    cli.add_argument("--show-gaps", action="store_true")
    args = cli.parse_args()
    try:
        result = {}
        for name, view in prepare(args.branch_id).items():
            info = {
                "sha": view.sha,
                "extractor": VERSION,
                "files": len(view.graph),
                "parsed": view.parsed,
                "edges": view.graph.number_of_edges(),
                "gaps": sum(map(len, view.gaps.values())),
            }
            if args.show_gaps:
                info["details"] = view.gaps
            if args.dependents:
                info["dependents"] = (
                    view.dependents(args.dependents, transitive=not args.direct)
                    if args.dependents in view.graph
                    else None
                )
            result[name] = info
        print(json.dumps(result, sort_keys=True))
    except SyncError as exc:
        cli.error(exc.code)
    except Failure:
        cli.error("github_verification_failed")
    except Exception:  # noqa: BLE001 - suppress sensitive provider and database details
        cli.error("graph_unavailable")


if __name__ == "__main__":
    main()
