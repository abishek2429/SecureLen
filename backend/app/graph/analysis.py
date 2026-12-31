"""Bounded analysis of a leased, fingerprint-verified snapshot."""

import hashlib
import json
import subprocess
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from importlib.metadata import version
from pathlib import Path
from typing import Literal

from pydantic import TypeAdapter

from app.sync.storage import SyncError

VERSION = "/".join(
    (
        "imports-v1",
        "python-" + sys.version.split()[0],
        *(
            name + "-" + version(name)
            for name in (
                "tree-sitter",
                "tree-sitter-javascript",
                "tree-sitter-typescript",
            )
        ),
    )
)
MAX_FILE = 512 * 1024
MAX_BATCH = 64 << 20
MAX_FILES = 20000
Kind = Literal[
    "import", "ambiguous", "unresolved", "dynamic", "wildcard", "syntax", "unsupported"
]
OUTPUT = TypeAdapter(list[tuple[int, int, Kind, int | None]])


def language(path):
    if path.endswith(".py"):
        return "Python"
    if path.endswith((".ts", ".tsx", ".mts", ".cts")):
        return "TypeScript"
    if path.endswith((".js", ".jsx", ".mjs", ".cjs")):
        return "JavaScript"
    return None


@dataclass
class Analysis:
    edges: list[tuple[str, str, int]] = field(default_factory=list)
    gaps: dict = field(default_factory=lambda: defaultdict(list))
    parsed: int = 0


def run_parser(payload):
    with tempfile.TemporaryFile() as output:
        try:
            subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(Path(__file__).with_name("extract.py").resolve()),
                ],
                input=payload,
                stdout=output,
                stderr=subprocess.DEVNULL,
                env={},
                cwd="/",
                timeout=30,
                check=True,
            )
            output.seek(0)
            rows = OUTPUT.validate_json(output.read((4 << 20) + 1), strict=True)
            if len(rows) > 50000:
                raise ValueError
            return rows
        except (OSError, subprocess.SubprocessError, ValueError):
            raise SyncError("parser_failed") from None


def analyze(root, files, limited):
    if len(files) > MAX_FILES:
        raise SyncError("resource_limit")
    paths = sorted(files)
    result = Analysis()
    if limited:
        result.gaps[""].append((0, "incomplete_snapshot"))
    payload = bytearray(json.dumps(paths, ensure_ascii=False).encode() + b"\n")
    for index, path in enumerate(paths):
        if not language(path):
            result.gaps[path].append((0, "unsupported"))
            continue
        with (root / path).open("rb") as stream:
            data = stream.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            result.gaps[path].append((0, "oversized"))
            continue
        if hashlib.sha256(data).hexdigest() != files[path]:
            raise SyncError("manifest_mismatch")
        try:
            text = data.decode("utf-8-sig")
            if "\x00" in text:
                raise ValueError
        except ValueError:
            result.gaps[path].append((0, "encoding"))
            continue
        payload.extend(json.dumps([index, text], ensure_ascii=False).encode() + b"\n")
        if len(payload) > MAX_BATCH:
            raise SyncError("resource_limit")
        result.parsed += 1
    if result.parsed:
        for src, line, kind, dst in run_parser(payload):
            if not 0 <= src < len(paths) or not 1 <= line <= MAX_FILE + 1:
                raise SyncError("parser_failed")
            if kind == "import":
                if dst is None or not 0 <= dst < len(paths):
                    raise SyncError("parser_failed")
                result.edges.append((paths[src], paths[dst], line))
            else:
                result.gaps[paths[src]].append((line, kind))
    return result
