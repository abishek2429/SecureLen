"""Provider contract checks. These use synthetic reports, not CLI execution."""

import json
from dataclasses import replace
from uuid import uuid4

import pytest

from app.scanners.adapter import Adapter
from app.scanners.contracts import GITLEAKS, OSV, SEMGREP, TOOLS, Output, Plan, State

SCOPE = Plan("a" * 64, "b" * 64, ("demo.py",), frozenset({"marker"}))
CANARY = "private-test-value"


class Stub:
    def __init__(self, tool, output):
        self.identity = (tool.version, tool.sha256)
        self.scope = SCOPE
        self.output = output
        self.calls = 0

    def plan(self, tool, job_ref):
        return self.scope

    def probe(self, tool):
        return self.identity

    def execute(self, tool, job_ref):
        self.calls += 1
        if isinstance(self.output, Exception):
            raise self.output
        return self.output


def collect(tool, output):
    return Adapter(tool, Stub(tool, output)).collect(job_ref=uuid4())


def semgrep(**fields):
    return Output(
        0,
        json.dumps(
            {
                "version": SEMGREP.version,
                "results": [],
                "paths": {"scanned": ["demo.py"]},
                "skipped_rules": [],
                "errors": [],
                **fields,
            }
        ).encode(),
    )


@pytest.mark.parametrize("tool", TOOLS)
def test_unavailable_or_denied(tool):
    runner = Stub(tool, None)
    adapter = Adapter(tool, runner)
    ref = uuid4()
    for pin in [None, ("old", tool.sha256), (tool.version, "unknown")]:
        runner.identity = pin
        assert adapter.collect(job_ref=ref).state == State.UNAVAILABLE
    runner.identity = (tool.version, tool.sha256)
    runner.scope = None
    assert adapter.collect(job_ref=ref).reason == "unauthorized_or_missing"
    runner.scope = replace(SCOPE, mode="incremental")
    assert adapter.collect(job_ref=ref).state == State.UNSUPPORTED
    runner.scope = replace(SCOPE, files=("../demo.py",))
    assert adapter.collect(job_ref=ref).state == State.UNSUPPORTED
    assert runner.calls == 0


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize(
    ("out", "reason"),
    [
        (Output(0, b""), "invalid_report"),
        (Output(0, b'{"results":'), "invalid_report"),
        (Output(0, b"x" * 1048577), "report_limit"),
        (Output(2, b"[]"), "tool_failure"),
        (Output(-9, b""), "tool_failure"),
        (TimeoutError(CANARY), "deadline"),
        (FileNotFoundError(CANARY), "runner_unavailable"),
        (RuntimeError(CANARY), "runner_failure"),
    ],
)
def test_failure_is_never_clean(tool, out, reason, caplog):
    result = collect(tool, out)
    assert result.reason == reason
    assert result.state in (State.FAILED, State.TIMED_OUT, State.UNAVAILABLE)
    assert not result.confirmed and not result.observations
    assert CANARY not in repr(result) + caplog.text


def test_semgrep_coverage_and_provenance():
    assert collect(SEMGREP, semgrep(version="old")).state == State.FAILED
    for out in [
        semgrep(errors=[CANARY]),
        semgrep(skipped_rules=[{}]),
        semgrep(paths={"scanned": []}),
    ]:
        assert collect(SEMGREP, out).state == State.PARTIAL
    runner = Stub(SEMGREP, semgrep())
    runner.scope = replace(SCOPE, excluded=("other.py",))
    ref = uuid4()
    result = Adapter(SEMGREP, runner).collect(job_ref=ref)
    assert result.state == State.PARTIAL and result.reason == "scope_gap"
    assert result.confirmed == result.requested == SCOPE.files
    assert result.job_ref == ref and result.excluded == ("other.py",)
    assert result.snapshot_digest == SCOPE.snapshot_digest
    assert result.policy_digest == SCOPE.policy_digest
    assert collect(SEMGREP, semgrep()).state == State.COMPLETED


@pytest.mark.parametrize(
    "path", ["/etc/file", "../demo.py", "a/../demo.py", "other.py", "a\\demo.py"]
)
def test_unexpected_report_path(path):
    assert collect(SEMGREP, semgrep(paths={"scanned": [path]})).state == State.FAILED


def test_redaction_and_exit_consistency(caplog):
    leak = {
        "File": "demo.py",
        "StartLine": 1,
        "EndLine": 2,
        "RuleID": "marker",
        "Secret": CANARY,
        "Match": CANARY,
        "Fingerprint": CANARY,
        "Message": CANARY,
    }
    body = json.dumps([leak]).encode()
    out = Output(1, body)
    result = collect(GITLEAKS, out)
    assert result.state == State.PARTIAL and not result.confirmed
    assert result.observations[0].end == 2
    assert CANARY not in repr(result) + repr(out) + caplog.text
    for bad in [{"StartLine": 3}, {"EndLine": 0}, {"RuleID": CANARY}, {"File": CANARY}]:
        rejected = collect(GITLEAKS, Output(1, json.dumps([{**leak, **bad}]).encode()))
        assert rejected.state == State.FAILED and CANARY not in repr(rejected)
    assert collect(GITLEAKS, Output(0, body)).state == State.FAILED
    assert collect(GITLEAKS, Output(1, b"[]")).state == State.FAILED
    assert collect(GITLEAKS, Output(0, b"[]")).state == State.PARTIAL


def test_osv_empty_inventory_and_inconsistent_exit():
    assert collect(OSV, Output(0, b'{"results":[]}')).state == State.PARTIAL
    assert collect(OSV, Output(1, b'{"results":[]}')).state == State.FAILED
    source = {"type": "lockfile", "path": "/lab/demo.py"}
    output = Output(
        0, json.dumps({"results": [{"source": source, "packages": []}]}).encode()
    )
    assert collect(OSV, output).reason == "empty_inventory"
