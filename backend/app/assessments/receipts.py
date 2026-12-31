"""Compact receipts for accepted signed reports. No raw report or key storage."""

import hashlib
import json
from typing import Literal
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import select

from app.assessments import evidence
from app.config import Settings
from app.enums import Coverage, ScanStatus
from app.github.service import active_connections
from app.models import (
    Commit,
    RepositoryBranch,
    Scan,
    ScanTarget,
    SourceFile,
    Vulnerability,
    VulnerabilityOccurrence,
)
from app.scanners.contracts import SEMGREP, TOOLS, State


class EvidenceSummary(BaseModel):
    scan_id: UUID
    state: Literal[
        "PENDING", "INCOMPLETE", "UNAVAILABLE", "MISMATCH", "HISTORICAL", "CURRENT"
    ]
    receipt_digest: str | None = None
    packet_digest: str | None = None
    signer_digest: str | None = None
    policy_digest: str | None = None


def digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def binding(scan, files, detectors, observations):
    meta = scan.coverage_details
    return digest(
        {
            "format": 1,
            "scan": str(scan.id),
            "repository": str(scan.repository_id),
            "branch": str(scan.branch_id),
            "commit": str(scan.commit_id),
            "type": scan.scan_type,
            "base": str(scan.base_commit_id),
            "manifest": files,
            "detectors": detectors,
            "observations": sorted(digest(tuple(row)) for row in observations),
            "context": {
                key: meta.get(key)
                for key in (
                    "version",
                    "detectors",
                    "full_review",
                    "refresh_at",
                    "sha",
                    "snapshot",
                    "signer",
                    "packet_digest",
                    "policy",
                    "connection",
                    "installation",
                    "owner",
                    "tools",
                    "carried",
                    "baseline_scan",
                    "base_packet",
                )
            },
        }
    )


def fresh_scope(tool, files, meta):
    paths = evidence.scope(tool, files)
    if tool == SEMGREP:
        paths.difference_update(meta.get("carried", ()))
    return paths


def issue(scan, files, reports, results):
    """Called only inside complete publication, after signature and grant checks."""
    detectors = {}
    for result in results:
        tool = result.tool
        # Reconstructing fresh coverage later requires exact equality here.
        if (
            result.state != State.COMPLETED
            or result.job_ref != scan.id
            or result.snapshot_digest != scan.coverage_details["snapshot"]
            or result.policy_digest != scan.coverage_details["policy"]
            or result.excluded
            or set(result.confirmed) != set(result.requested)
            or set(result.confirmed) != fresh_scope(tool, files, scan.coverage_details)
        ):
            raise ValueError("Unconfirmed assessment scope")
        detectors[tool.name] = sorted(
            {digest(name) for name in reports[tool.name].detectors}
        )
    observations = (
        (r.tool.name, item.detector, item.path, item.start, item.end)
        for r in results
        for item in r.observations
    )
    return {
        "digest": binding(scan, files, detectors, observations),
        "detectors": detectors,
    }


def consistent(db, scan, files):
    # Validation status and other mutable triage fields may legitimately change.
    occ = VulnerabilityOccurrence
    observations = db.execute(
        select(
            occ.scanner,
            Vulnerability.category,
            SourceFile.path,
            occ.start_line,
            occ.end_line,
        )
        .select_from(occ)
        .join(Vulnerability, Vulnerability.id == occ.vulnerability_id)
        .join(SourceFile, SourceFile.id == occ.file_id)
        .where(occ.scan_id == scan.id)
    )
    receipt = scan.coverage_details.get("receipt")
    return (
        isinstance(receipt, dict)
        and isinstance(receipt.get("detectors"), dict)
        and binding(scan, files, receipt["detectors"], observations)
        == receipt.get("digest")
    )


def inspect(db, scan: Scan, *, lock=False):
    result = EvidenceSummary(scan_id=scan.id, state="INCOMPLETE")
    if scan.status in (ScanStatus.QUEUED, ScanStatus.RUNNING):
        result.state = "PENDING"
        return result
    meta = scan.coverage_details or {}
    if (
        scan.status != ScanStatus.COMPLETED
        or scan.coverage != Coverage.COMPLETE
        or meta.get("limited") is not False
    ):
        return result
    receipt = meta.get("receipt")
    if not receipt:
        result.state = "UNAVAILABLE"
        return result
    files = dict(
        db.execute(
            select(SourceFile.path, SourceFile.content_hash).where(
                SourceFile.commit_id == scan.commit_id
            )
        ).all()
    )
    if not consistent(db, scan, files) or db.get(
        Commit, scan.commit_id
    ).sha != meta.get("sha"):
        result.state = "MISMATCH"
        return result
    result.receipt_digest = receipt["digest"]
    result.packet_digest = meta["packet_digest"]
    result.signer_digest = meta["signer"]
    result.policy_digest = meta["policy"]
    settings = Settings()
    query = active_connections().where(
        RepositoryBranch.id == scan.branch_id,
        RepositoryBranch.missing.is_(False),
        RepositoryBranch.baseline_scan_id == scan.id,
        RepositoryBranch.latest_commit_id == scan.commit_id,
        RepositoryBranch.observed_sha == meta["sha"],
    )
    if lock:
        # Publication takes the branch lock before the finding lock. Avoid
        # waiting in reverse order, and decline verification during a write.
        query = query.with_for_update(read=True, skip_locked=True)
    current = db.execute(query.execution_options(populate_existing=True)).one_or_none()
    if (
        current
        and str(current.User.id) == meta["owner"]
        and current.Repository.connected_at.isoformat() == meta["connection"]
        and current.Repository.installation_id == meta["installation"]
        and evidence.configured(settings)
        and result.policy_digest == settings.assessment_policy_digest
        and result.signer_digest == evidence.signer(settings)
    ):
        result.state = "CURRENT"
    else:
        result.state = "HISTORICAL"
    return result


def limitations(db, vuln, scan: Scan):
    """Reasons absence cannot establish a fix for this particular finding."""
    paths = set(
        db.scalars(
            select(SourceFile.path)
            .join(
                VulnerabilityOccurrence,
                VulnerabilityOccurrence.file_id == SourceFile.id,
            )
            .where(VulnerabilityOccurrence.vulnerability_id == vuln.id)
            .distinct()
        )
    )
    if not paths:
        return ["no_historical_paths"]
    targets = set(
        db.scalars(
            select(SourceFile.path)
            .join(ScanTarget, ScanTarget.file_id == SourceFile.id)
            .where(ScanTarget.scan_id == scan.id, SourceFile.path.in_(paths))
        )
    )
    if paths != targets:
        return ["target_file_not_in_scan_targets"]
    summary = inspect(db, scan, lock=True)
    if summary.state != "CURRENT":
        return ["evidence_" + summary.state.lower()]
    meta = scan.coverage_details
    tool = next((t for t in TOOLS if t.name == vuln.detection_source), None)
    if tool is None or digest(vuln.category) not in meta["receipt"]["detectors"].get(
        tool.name, ()
    ):
        return ["detector_not_covered"]
    if not paths.issubset(fresh_scope(tool, paths, meta)):
        return ["fresh_file_evidence_required"]
    return []
