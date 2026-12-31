"""Trusted runner inputs and sanitized, non-persistent assessment evidence."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from app.enums import Severity


class State(StrEnum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


@dataclass(frozen=True)
class Tool:
    name: str
    version: str
    sha256: str
    scope: str
    languages: tuple[str, ...]
    modes: tuple[str, ...] = ("snapshot",)
    timeout_seconds: int = 30
    report_bytes: int = 1048576


SEMGREP = Tool(
    "semgrep",
    "1.190.0",
    "6a93bd55b979c9bbb9297bc30d6df287e38ddb77fc4102ea03247075d751cadb",
    "files",
    ("python", "javascript", "typescript"),
)
GITLEAKS = Tool(
    "gitleaks",
    "8.30.1",
    "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
    "directory",
    ("text",),
)
OSV = Tool(
    "osv-scanner",
    "2.8.1",
    "57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f",
    "manifest",
    ("PyPI",),
)
TOOLS = (SEMGREP, GITLEAKS, OSV)


@dataclass(frozen=True)
class Plan:
    """From a trusted resolver only. No CLI options, remote inputs or raw code."""

    snapshot_digest: str
    policy_digest: str
    files: tuple[str, ...]
    detectors: frozenset[str]
    excluded: tuple[str, ...] = ()
    mode: str = "snapshot"


@dataclass(frozen=True)
class Output:
    code: int
    body: bytes = field(repr=False)


class Runner(Protocol):
    def probe(self, tool: Tool) -> tuple[str, str] | None:
        """Return observed version and verified artifact digest, or unavailable."""
        ...

    def plan(self, tool: Tool, job_ref: UUID) -> Plan | None:
        """Authorize the reference and resolve trusted scope and policy."""
        ...

    def execute(self, tool: Tool, job_ref: UUID) -> Output:
        """Enforce immutable inputs, resource limits, isolation and deadline."""
        ...


@dataclass(frozen=True)
class Observation:
    detector: str
    path: str
    start: int | None = None
    end: int | None = None
    severity: Severity | None = None
    original_severity: str | None = None


@dataclass(frozen=True)
class Result:
    job_ref: UUID
    tool: Tool
    state: State
    reason: str | None
    elapsed_ms: int
    snapshot_digest: str | None = None
    policy_digest: str | None = None
    requested: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    confirmed: tuple[str, ...] = ()
    observations: tuple[Observation, ...] = ()
