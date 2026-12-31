"""Single adapter boundary. Runners own isolation, adapters own report semantics."""

from time import monotonic
from uuid import UUID

from app.scanners.contracts import SEMGREP, TOOLS, Output, Result, Runner, State, Tool
from app.scanners.reports import parse, valid_plan


class Adapter:
    def __init__(self, tool: Tool, runner: Runner):
        if tool not in TOOLS:
            raise ValueError("Unsupported scanner")
        self.tool = tool
        self.runner = runner

    def collect(self, *, job_ref: UUID) -> Result:
        start = monotonic()
        tool = self.tool
        scope = {}

        def result(state, reason, confirmed=(), observations=()):
            return Result(
                job_ref,
                tool,
                state,
                reason,
                round((monotonic() - start) * 1000),
                **scope,
                confirmed=confirmed,
                observations=observations,
            )

        try:
            plan = self.runner.plan(tool, job_ref)
            if plan is None:
                return result(State.UNAVAILABLE, "unauthorized_or_missing")
            if plan.mode not in tool.modes or not valid_plan(plan):
                return result(State.UNSUPPORTED, "unsupported_scope")
            scope = {
                "snapshot_digest": plan.snapshot_digest,
                "policy_digest": plan.policy_digest,
                "requested": plan.files,
                "excluded": plan.excluded,
            }
            probe = self.runner.probe(tool)
            if not probe:
                return result(State.UNAVAILABLE, "unavailable")
            if probe != (tool.version, tool.sha256):
                return result(State.UNAVAILABLE, "incompatible_artifact")
            output = self.runner.execute(tool, job_ref)
        except TimeoutError:
            return result(State.TIMED_OUT, "deadline")
        except OSError:
            return result(State.UNAVAILABLE, "runner_unavailable")
        except Exception:  # noqa: BLE001 - never expose provider details
            return result(State.FAILED, "runner_failure")
        if (
            not isinstance(output, Output)
            or type(output.code) is not int
            or not isinstance(output.body, bytes)
        ):
            return result(State.FAILED, "invalid_report")
        if len(output.body) > tool.report_bytes:
            return result(State.FAILED, "report_limit")
        if output.code not in ((0,) if tool == SEMGREP else (0, 1)):
            return result(State.FAILED, "tool_failure")
        try:
            units, observations, reason = parse(tool, plan, output)
        except (ValueError, RecursionError):
            return result(State.FAILED, "invalid_report")
        return result(
            State.PARTIAL if reason else State.COMPLETED, reason, units, observations
        )
