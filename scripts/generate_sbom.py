"""Generate a CycloneDX 1.5 JSON SBOM directly from uv.lock and package-lock.json.

No network requests or third-party dependencies required.
"""

import json
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def python_components(lock_path: Path) -> list[dict]:
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    items = []
    for pkg in data.get("package", []):
        name = pkg.get("name")
        version = pkg.get("version")
        if not name or not version:
            continue
        items.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{name.lower()}@{version}",
                "scope": "required",
            }
        )
    return items


def npm_components(lock_path: Path) -> list[dict]:
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    items = []
    for path, meta in sorted((data.get("packages") or {}).items()):
        if not path:
            continue
        name = meta.get("name") or path.split("node_modules/")[-1]
        version = meta.get("version")
        if not name or not version:
            continue
        items.append(
            {
                "type": "library",
                "name": name,
                "version": version,
                "purl": f"pkg:npm/{name}@{version}",
                "scope": "excluded" if meta.get("dev") else "required",
            }
        )
    return items


def build_sbom() -> dict:
    components = python_components(ROOT / "backend" / "uv.lock") + npm_components(
        ROOT / "frontend" / "package-lock.json"
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {
                "type": "application",
                "name": "SecureLen",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        },
        "components": sorted(components, key=lambda c: c["purl"]),
    }


if __name__ == "__main__":
    json.dump(build_sbom(), sys.stdout, indent=2)
    sys.stdout.write("\n")
