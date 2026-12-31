"""Receipt scope must agree with the tool-specific signed decision."""

from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.assessments import receipts
from app.scanners.contracts import GITLEAKS, SEMGREP, Result, State


def test_carried_credit_is_tool_specific():
    files = {"new.py", "old.py", "notes.txt"}
    meta = {"carried": ["old.py"]}
    assert receipts.fresh_scope(SEMGREP, files, meta) == {"new.py"}
    assert receipts.fresh_scope(GITLEAKS, files, meta) == files


@pytest.mark.parametrize("confirmed", [(), ("old.py",), ("new.py", "old.py")])
def test_complete_label_cannot_override_fresh_scope(confirmed):
    scan = SimpleNamespace(
        id=uuid4(),
        coverage_details={
            "snapshot": "a" * 64,
            "policy": "b" * 64,
            "carried": ["old.py"],
        },
    )
    result = Result(
        scan.id,
        SEMGREP,
        State.COMPLETED,
        None,
        1,
        snapshot_digest="a" * 64,
        policy_digest="b" * 64,
        requested=("new.py",),
        confirmed=confirmed,
    )
    with pytest.raises(ValueError, match="Unconfirmed assessment scope"):
        receipts.issue(scan, {"new.py", "old.py"}, {}, [result])
