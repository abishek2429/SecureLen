"""Compare enabled Codex repository skills with this checkout, without a model call."""

import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / ".agents" / "skills"


def discover(home):
    requests = [
        ("initialize", {"clientInfo": {"name": "securelen", "version": "1"}}),
        ("skills/list", {"cwds": [str(ROOT)], "forceReload": True}),
    ]
    with subprocess.Popen(
        ["codex", "app-server"],
        cwd=ROOT,
        env=dict(os.environ, CODEX_HOME=home, RUST_LOG="error"),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as server:
        try:
            for index, (method, params) in enumerate(requests):
                request = {"id": index, "method": method, "params": params}
                print(json.dumps(request), file=server.stdin, flush=True)
                for line in server.stdout:
                    reply = json.loads(line)
                    if reply.get("id") == index:
                        break
                else:
                    raise SystemExit("Codex closed before returning " + method)
                if "error" in reply:
                    raise SystemExit(str(reply["error"]))
            return reply["result"]["data"][0]
        finally:
            server.terminate()


if __name__ == "__main__":
    expected = {
        d.name for d in SKILLS.iterdir() if d.is_dir() and not d.name.startswith(".")
    }
    with tempfile.TemporaryDirectory() as home:
        result = discover(home)
    found = {
        s["name"]
        for s in result["skills"]
        if s["scope"] == "repo"
        and s["enabled"]
        and Path(s["path"]) == SKILLS / s["name"] / "SKILL.md"
    }
    print(f"Isolated CLI discovery in {ROOT}: {len(found)}/{len(expected)}")
    print(", ".join(sorted(found)))
    if result["errors"] or not expected or expected != found:
        raise SystemExit(
            f"Mismatch: {sorted(expected ^ found)}. Errors: {result['errors']}"
        )
