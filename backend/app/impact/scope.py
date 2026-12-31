"""Explain review inventories. These estimates confer no coverage or execution rights."""

import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import PurePosixPath

import networkx as nx

from app.assessments import evidence
from app.enums import Change
from app.graph.service import View
from app.impact.changes import Delta
from app.scanners.contracts import GITLEAKS, OSV, SEMGREP, TOOLS, State

SHARED = re.compile(
    r"(^|[./_-])(auth|authentication|authorization|authn|authz|acl|permissions?|"
    r"security|identity|session|middleware|settings|config|policy|policies)([./_-]|$)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ReviewScope:
    mode: str
    reasons: list[str]
    selected: list[str]
    excluded: dict[str, list[str]]


def policy_gaps(details, cfg):
    if not details:
        return {"missing_baseline_policy"}
    reasons = set()
    if (
        not evidence.configured(cfg)
        or details.get("policy") != cfg.assessment_policy_digest
    ):
        reasons.add("policy_unverified")
    if not cfg.assessment_file_local_policy_digest or (
        cfg.assessment_file_local_policy_digest != cfg.assessment_policy_digest
    ):
        reasons.add("file_local_rules_unconfirmed")
    if not details.get("snapshot") or details.get("limited") is not False:
        reasons.add("baseline_coverage_unverified")
    for tool in TOOLS:
        prior = details.get("tools", {}).get(tool.name, {})
        if (
            prior.get("state") != State.COMPLETED
            or prior.get("version") != tool.version
            or prior.get("artifact") != tool.sha256
        ):
            reasons.add("incompatible_" + tool.name)
    return reasons


def reachable(graph, roots):
    """Multiple seeds, one visit per node even with cycles."""
    seeds = roots.intersection(graph)
    if not seeds:
        return set()
    return {path for layer in nx.bfs_layers(graph, seeds) for path in layer} - seeds


def affected(changes: list[Delta], old: View | None, new: View | None, files, prior):
    reasons = defaultdict(set)
    before, after = set(), set()
    renamed = {}
    for change in changes:
        if change.previous_path:
            before.add(change.previous_path)
        if change.current_path:
            after.add(change.current_path)
            reasons[change.current_path].add(change.kind.lower())
        if change.kind == Change.RENAMED:
            renamed[change.previous_path] = change.current_path

    def mark(paths, label, *, historical=False):
        for name in paths:
            path = renamed.get(name, name) if historical else name
            if path in files:
                reasons[path].add(label)

    mark(prior, "prior_observation", historical=True)
    if old:
        mark(
            reachable(old.graph.reverse(copy=False), before),
            "baseline_importer",
            historical=True,
        )
    if new:
        mark(reachable(new.graph.reverse(copy=False), after), "current_importer")
    # Only the affected modules and prior observations need forward context.
    # Do not turn every sibling importer of a shared library into a changed unit.
    impacted = set(reasons)
    if old:
        mark(
            reachable(old.graph, impacted | before), "baseline_context", historical=True
        )
    if new:
        mark(reachable(new.graph, impacted), "current_context")
    return {p: sorted(tags) for p, tags in sorted(reasons.items()) if p in files}


def graph_gaps(view, label):
    if view is None:
        return {label + "_graph_missing"}
    gaps = set()
    for path, entries in view.gaps.items():
        for _, code in entries:
            # Dependency roots have a separate whole-inventory review below.
            if code == "unsupported" and PurePosixPath(path).name == "requirements.txt":
                continue
            gaps.add(label + "_" + code)
    return gaps


def select_scopes(files, changes, old, new, prior, fallback):
    """Compare the supported full inventory with the proposed review set."""
    reasons = set(fallback)
    reasons.update(graph_gaps(old, "baseline"))
    reasons.update(graph_gaps(new, "current"))
    if new and set(new.graph) != files:
        reasons.add("current_inventory_mismatch")
    if old:
        removed = {c.previous_path for c in changes if c.previous_path}
        added = {c.current_path for c in changes if c.current_path}
        if (set(old.graph) - removed) | added != files:
            reasons.add("diff_inventory_mismatch")
    source = evidence.scope(SEMGREP, files)
    for change in changes:
        for path in (change.previous_path, change.current_path):
            if path is None:
                continue
            if SHARED.search(path):
                reasons.add("shared_configuration_or_access_control")
            if path not in evidence.scope(SEMGREP, [path]):
                reasons.add("non_source_or_manifest_change")
        if change.previous_path and old and change.previous_path not in old.graph:
            reasons.add("baseline_path_missing")
        if change.current_path and change.current_path not in files:
            reasons.add("current_path_missing")
    impact = affected(changes, old, new, files, prior)
    proposed = source.intersection(impact)
    if not changes:
        reasons.add("no_tree_changes")
    if not proposed:
        reasons.add("no_supported_subset")
    elif len(proposed) * 2 >= len(source):
        reasons.add("widespread_impact")

    def inventory(tool, why):
        supported = evidence.scope(tool, files)
        selected = supported if why else proposed
        excluded = {
            "outside_tool_scope": sorted(files - supported),
            "outside_candidate_set": sorted(supported - selected),
        }
        mode = "FULL" if why else "TARGETED"
        if not supported:
            mode = "UNAVAILABLE"
            why = why | {"no_supported_inputs"}
        return ReviewScope(mode, sorted(why), sorted(selected), excluded)

    scopes = {
        SEMGREP.name: inventory(SEMGREP, reasons),
        GITLEAKS.name: inventory(GITLEAKS, {"snapshot_only"}),
        OSV.name: inventory(OSV, {"all_supported_dependency_roots"}),
    }
    return impact, scopes
