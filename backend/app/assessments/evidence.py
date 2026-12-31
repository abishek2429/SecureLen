"""Read already produced reports from a private reviewer-controlled inbox."""

import hashlib
import os
import re
import stat
from dataclasses import replace
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field

from app.graph.analysis import language
from app.scanners.adapter import Adapter
from app.scanners.contracts import (
    GITLEAKS,
    OSV,
    SEMGREP,
    TOOLS,
    Output,
    Plan,
    Result,
    State,
)

MAX_BYTES = 8 * 1024**2


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Report(Record):
    version: str
    artifact: str
    detectors: list[str] = Field(max_length=5000)
    exit_code: int
    body: str = Field(repr=False)
    exclusions: list[str] = []
    # Separate evidence supplied by a trusted reviewer, never inferred from matches.
    verified_file_coverage: bool = False
    reviewed_hashes: dict[str, str] = {}


class Bundle(Record):
    scan: UUID
    branch: UUID
    repository: UUID
    commit: str
    snapshot: str
    policy: str
    reports: dict[str, Report]
    baseline_scan: UUID | None = None
    carried_hashes: dict[str, str] = Field(default_factory=dict, max_length=20000)


def signer(cfg):
    return hashlib.sha256(cfg.assessment_public_key.encode()).hexdigest()


def configured(cfg):
    return all(
        re.fullmatch("[0-9a-f]{64}", field)
        for field in (cfg.assessment_public_key, cfg.assessment_policy_digest)
    )


def packet_path(cfg, scan):
    root = Path(cfg.assessment_inbox)
    if (
        not configured(cfg)
        or not root.is_absolute()
        or root.resolve() != root
        or root.is_relative_to(Path(__file__).resolve().parents[3])
        or not root.is_dir()
        or root.stat().st_mode & 0o077
    ):
        raise ValueError
    return root / f"{scan.id}.signed"


def read(cfg, scan):
    fd = os.open(packet_path(cfg, scan), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError
        packet = stream.read(MAX_BYTES + 1)
    if not 64 < len(packet) <= MAX_BYTES:
        raise ValueError
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(cfg.assessment_public_key))
    key.verify(packet[:64], packet[64:])
    bundle = Bundle.model_validate_json(packet[64:])
    meta = scan.coverage_details
    if (
        bool(bundle.carried_hashes) != (bundle.baseline_scan is not None)
        or (
            bundle.baseline_scan is not None
            and (
                scan.trigger != "PUSH"
                or str(bundle.baseline_scan) != meta.get("baseline_scan")
            )
        )
        or bundle.scan != scan.id
        or bundle.branch != scan.branch_id
        or bundle.repository != scan.repository_id
        or bundle.commit != meta["sha"]
        or bundle.snapshot != meta["snapshot"]
        or bundle.policy != meta["policy"]
        or bundle.policy != cfg.assessment_policy_digest
        or bundle.reports.keys() - {t.name for t in TOOLS}
    ):
        raise ValueError
    return bundle, hashlib.sha256(packet).hexdigest()


def scope(tool, files):
    if tool == SEMGREP:
        return {
            p
            for p in files
            if p.endswith((".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"))
        }
    if tool == OSV:
        return {p for p in files if Path(p).name == "requirements.txt"}
    return set(files)


def limitations(inventory, files):
    reasons = []
    if inventory["limited"] or len(files) != inventory["files"]:
        reasons.append("incomplete_snapshot")
    if inventory["features"].get("binary"):
        reasons.append("binary_content")
    if any(language(path) for path in set(files) - scope(SEMGREP, files)):
        reasons.append("unsupported_source_type")
    # The pinned decoder accepts PyPI requirements only.
    other = {
        "pyproject.toml",
        "pipfile",
        "pipfile.lock",
        "poetry.lock",
        "uv.lock",
        "pdm.lock",
        "setup.py",
        "setup.cfg",
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
    }
    for path in files:
        name = Path(path).name.lower()
        if name in other or (
            name.startswith("requirements") and name != "requirements.txt"
        ):
            reasons.append("unsupported_dependency_manifest")
            break
    return reasons


class Review:
    """Offline adapter transport. No command, URL or executable is accepted."""

    def __init__(self, bundle, files, *, carried=()):
        self.carried = carried
        self.bundle = bundle
        self.files = files

    def plan(self, tool, job_ref):
        if job_ref != self.bundle.scan:
            return None
        report = self.bundle.reports[tool.name]
        requested = scope(tool, self.files)
        if tool == SEMGREP:
            requested.difference_update(self.carried)
        excluded = set(report.exclusions)
        if not excluded.issubset(requested) or {
            "fixture-marker",
            "SECURELEN-TEST-1",
        }.intersection(report.detectors):
            raise ValueError
        return Plan(
            self.bundle.snapshot,
            self.bundle.policy,
            tuple(sorted(requested - excluded)),
            frozenset(report.detectors),
            tuple(sorted(excluded)),
        )

    def probe(self, tool):
        report = self.bundle.reports[tool.name]
        return report.version, report.artifact

    def execute(self, tool, job_ref):
        report = self.bundle.reports[tool.name]
        return Output(report.exit_code, report.body.encode())

    def collect(self, tool):
        if tool.name not in self.bundle.reports:
            return Result(
                self.bundle.scan, tool, State.UNAVAILABLE, "report_missing", 0
            )
        result = Adapter(tool, self).collect(job_ref=self.bundle.scan)
        if (
            tool == GITLEAKS
            and result.reason == "coverage_unconfirmed"
            and not result.excluded
            and self.files
            and self.bundle.reports[tool.name].verified_file_coverage
            and self.bundle.reports[tool.name].reviewed_hashes == self.files
        ):
            # Credit the independently signed file inventory, not the JSON report.
            return replace(
                result, state=State.COMPLETED, reason=None, confirmed=result.requested
            )
        return result
