"""Parse pinned JSON formats. Do not propagate tool text, snippets or exceptions."""

import re

from pydantic import BaseModel, ConfigDict, PositiveInt, TypeAdapter

from app.enums import Severity
from app.scanners.contracts import (
    GITLEAKS,
    OSV,
    SEMGREP,
    Observation,
    Output,
    Plan,
    Tool,
)


class Record(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class Position(Record):
    line: PositiveInt


class Extra(Record):
    severity: str


class Match(Record):
    check_id: str
    path: str
    start: Position
    end: Position
    extra: Extra


class Paths(Record):
    scanned: list[str]
    skipped: list[object] = []


class SemgrepReport(Record):
    version: str
    paths: Paths
    results: list[Match]
    errors: list[object]
    skipped_rules: list[object]


class Leak(Record):
    RuleID: str
    File: str
    StartLine: PositiveInt
    EndLine: PositiveInt


class Advisory(Record):
    id: str


class Dependency(Record):
    name: str
    version: str
    ecosystem: str


class Package(Record):
    package: Dependency
    vulnerabilities: list[Advisory] = []


class Source(Record):
    path: str
    type: str


class Manifest(Record):
    source: Source
    packages: list[Package]


class Inventory(Record):
    errors: list[object] = []
    results: list[Manifest]


LEAKS = TypeAdapter(list[Leak])
LEVELS = {
    "INFO": Severity.INFO,
    "WARNING": Severity.MEDIUM,
    "ERROR": Severity.HIGH,
    **{s.value: s for s in Severity},
}


def valid_plan(plan: Plan):
    return (
        all(
            re.fullmatch("[0-9a-f]{64}", v)
            for v in (plan.snapshot_digest, plan.policy_digest)
        )
        and plan.files
        and plan.detectors
        and not set(plan.files).intersection(plan.excluded)
        and all(
            len(p) <= 512
            and all(part not in ("", ".", "..") for part in p.split("/"))
            and not re.search(r"[\\:\x00-\x1f\x7f]", p)
            for p in (*plan.files, *plan.excluded)
        )
        and all(re.fullmatch(r"[A-Za-z0-9._/-]{1,160}", d) for d in plan.detectors)
    )


def parse(tool: Tool, plan: Plan, output: Output):
    units = set()
    observations = []
    reason = None
    if tool == SEMGREP:
        report = SemgrepReport.model_validate_json(output.body)
        if report.version != tool.version:
            raise ValueError
        units.update(report.paths.scanned)
        if report.errors or report.skipped_rules or report.paths.skipped:
            reason = "scanner_gaps"
        for match in report.results:
            severity = match.extra.severity
            if severity not in LEVELS:
                raise ValueError
            observations.append(
                Observation(
                    match.check_id,
                    match.path,
                    match.start.line,
                    match.end.line,
                    LEVELS[severity],
                    severity,
                )
            )
    elif tool == GITLEAKS:
        # The JSON report enumerates matches, never a scanned-file manifest.
        reason = "coverage_unconfirmed"
        for leak in LEAKS.validate_json(output.body):
            observations.append(
                Observation(leak.RuleID, leak.File, leak.StartLine, leak.EndLine)
            )
    elif tool == OSV:
        inventory = Inventory.model_validate_json(output.body)
        if inventory.errors:
            reason = "scanner_gaps"
        for result in inventory.results:
            path = result.source.path.removeprefix("/lab/")
            if result.source.type != "lockfile" or path not in plan.files:
                raise ValueError
            if not result.packages:
                reason = "empty_inventory"
            for entry in result.packages:
                if (
                    entry.package.ecosystem not in tool.languages
                    or not entry.package.name
                    or not entry.package.version
                ):
                    raise ValueError
                units.add(path)
                for advisory in entry.vulnerabilities:
                    observations.append(Observation(advisory.id, path))
    else:
        raise ValueError
    if tool != SEMGREP and output.code != int(bool(observations)):
        raise ValueError
    if units.difference(plan.files) or len(observations) > 2000:
        raise ValueError
    for item in observations:
        if (
            item.detector not in plan.detectors
            or item.path not in plan.files
            or (item.start and item.end < item.start)
        ):
            raise ValueError
    if plan.excluded or units != set(plan.files):
        reason = reason or "scope_gap"
    return tuple(sorted(units)), tuple(observations), reason
