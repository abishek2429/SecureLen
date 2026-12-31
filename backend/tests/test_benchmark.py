"""Inert comparison protocol regressions. Wall-clock values are not pass criteria."""

import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@pytest.fixture(scope="module")
def benchmark():
    with pytest.MonkeyPatch.context() as patch:
        patch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
        import benchmark_reviews

        yield benchmark_reviews


@pytest.fixture(scope="module")
def measured(benchmark):
    return benchmark.run(repeats=1)


def test_matched_scope_and_review(measured, benchmark):
    assert measured["decision_counts"] == {"FULL": 4, "TARGETED": 7}
    assert len(list(benchmark.table(measured))) == 33
    assert "BENCH_LABEL" not in json.dumps(measured)
    for name, case in measured["cases"].items():
        modes = case["modes"]
        full = modes["full"]
        dep = modes["dependency_aware"]
        assert (
            full["selected"] == case["source_files"] == dep["selected"] + dep["carried"]
        )
        assert dep["missed_affected"] == ([] if case["base"] else None)
        assert dep["missed_vs_full"] == dep["missed_positive_labels"] == []
        assert dep["false_positive_labels"] == ["modules/mod_02.py"]
        assert modes["changed_only"]["carried"] == 0
        for mode, row in modes.items():
            tools = row["tools"]
            assert tools["gitleaks"]["confirmed"] == case["files"]
            assert tools["osv-scanner"]["confirmed"] == 1
            assert tools["semgrep"]["confirmed"] == row["selected"]
            state = tools["semgrep"]["state"]
            if mode == "changed_only":
                assert state == ("partial" if row["selected"] else "unavailable")
            else:
                assert state == ("partial" if name == "incomplete" else "completed")
            for metrics in [
                case["diff"],
                case["target_graph"],
                row["selection"],
                row["signed_review"],
            ]:
                assert metrics["parent_peak_python_bytes"] >= 0
                for metric in ("wall_ms", "cpu_ms"):
                    times = metrics[metric]
                    assert 0 <= times["min"] <= times["median"] <= times["max"]


def test_history_and_omissions(measured):
    cases = measured["cases"]

    def dep(name):
        return cases[name]["modes"]["dependency_aware"]

    assert cases["no_baseline"]["base"] is None
    assert "history_none" in dep("no_baseline")["reasons"]
    assert "history_non_linear" in dep("divergent")["reasons"]
    assert "non_source_or_manifest_change" in dep("manifest")["reasons"]
    assert "shared_configuration_or_access_control" in dep("auth")["reasons"]
    assert any(
        d["kind"] == "RENAMED"
        and d["previous_path"] == "web/util.ts"
        and d["current_path"] == "web/display.ts"
        for d in cases["rename"]["changes"]
    )
    assert any(
        d["kind"] == "DELETED" and d["current_path"] is None
        for d in cases["delete"]["changes"]
    )
    changed = cases["transitive"]["modes"]["changed_only"]
    assert set(changed["missed_affected"]) == {
        "web/client.ts",
        "web/view.tsx",
        "web/page.js",
    }
    assert "modules/mod_01.py" in changed["missed_positive_labels"]
    assert "modules/mod_01.py" not in dep("fix")["observed_labels"]
    assert "modules/mod_01.py" not in dep("fix")["outside_selection"]


def test_invalid_reports_are_rejected(benchmark, tmp_path):
    from types import SimpleNamespace

    import benchmark_cases as fixtures

    key = Ed25519PrivateKey.generate()
    cfg = SimpleNamespace(
        assessment_inbox=str(tmp_path.resolve()),
        assessment_public_key=key.public_key().public_bytes_raw().hex(),
        assessment_policy_digest=fixtures.POLICY,
    )
    base, cases = fixtures.corpus(0)
    hashes = benchmark._materialize(tmp_path / "target", cases[0].files)
    old = benchmark._materialize(tmp_path / "base", base)
    source = benchmark.evidence.scope(benchmark.SEMGREP, hashes)
    carry = {fixtures.LOCAL}
    scan = fixtures.packet(
        cases[0], "a" * 40, hashes, source - carry, carry, tmp_path, key, 10
    )
    with pytest.raises(ValueError, match="inconsistent carried"):
        benchmark.replay(cfg, scan, hashes, old, carry)
    path = tmp_path / f"{scan.id}.signed"
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(InvalidSignature):
        benchmark.replay(cfg, scan, hashes, old, carry)


@pytest.mark.parametrize("repeats,extra", [(0, 0), (31, 0), (1, -1), (1, 1001)])
def test_bounded_inputs(benchmark, repeats, extra):
    with pytest.raises(ValueError):
        benchmark.run(repeats, extra)
