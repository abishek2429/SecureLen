"""Check signed evidence reuse against a frozen branch and local file identities."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select

from app.assessments import evidence, receipts
from app.enums import ScanType
from app.impact import service as impact
from app.models import Scan, SourceFile
from app.scanners.contracts import SEMGREP


class Stale(Exception):
    pass


class FullRequired(Exception):
    def __init__(self, reasons):
        self.reasons = sorted(reasons)
        super().__init__("full_review_required")


def detectors(bundle):
    report = bundle.reports.get(SEMGREP.name)
    if not report:
        return None
    return hashlib.sha256(
        json.dumps(sorted(set(report.detectors))).encode()
    ).hexdigest()


def validate(db, scan, bundle, cfg, files):
    """Narrow only with independently attested, compatible unchanged evidence."""
    meta = scan.coverage_details
    result = impact.review(scan.branch_id)
    if (
        result["branch_version"] != meta["version"]
        or result["baseline_scan"] != meta["baseline_scan"]
        or result["snapshot"] != meta["snapshot"]
        or result["target"] != meta["sha"]
        or result["policy"] != meta["policy"]
    ):
        raise Stale
    proposal = result["review"][SEMGREP.name]
    reasons = set(proposal.reasons)
    baseline = db.get(Scan, bundle.baseline_scan) if bundle.baseline_scan else None
    if bundle.baseline_scan is not None and baseline is None:
        raise Stale
    if baseline:
        prior = baseline.coverage_details
        if (
            baseline.branch_id != scan.branch_id
            or not baseline.eligible_id
            or prior.get("signer") != evidence.signer(cfg)
            or prior.get("detectors") != detectors(bundle)
            or not prior.get("packet_digest")
            or any(
                prior.get(k) != meta[k] for k in ("owner", "installation", "connection")
            )
        ):
            reasons.add("incompatible_evidence")
        full = baseline
        if baseline.scan_type == ScanType.INCREMENTAL:
            full = db.get(Scan, UUID(prior["full_review"]))
        if (
            not full
            or full.branch_id != scan.branch_id
            or full.scan_type != ScanType.FULL
            or not full.eligible_id
            or full.completed_at + timedelta(days=cfg.assessment_full_refresh_days)
            <= datetime.now(UTC)
        ):
            reasons.add("full_refresh_due")
        carried = bundle.carried_hashes
        expected = evidence.scope(SEMGREP, files) - set(proposal.selected)
        if reasons or proposal.mode != "TARGETED" or set(carried) != expected:
            raise FullRequired(reasons or {"carry_selection_mismatch"})
        old = dict(
            db.execute(
                select(SourceFile.path, SourceFile.content_hash).where(
                    SourceFile.commit_id == baseline.commit_id
                )
            ).all()
        )
        if not receipts.consistent(db, baseline, old):
            raise FullRequired({"incompatible_evidence"})
        if any(
            old.get(p) != digest or files[p] != digest for p, digest in carried.items()
        ):
            raise FullRequired({"carry_hash_mismatch"})
        scan.scan_type = ScanType.INCREMENTAL
        scan.base_commit_id = baseline.commit_id
        meta = {
            **meta,
            "full_review": str(full.id),
            "refresh_at": (
                full.completed_at + timedelta(days=cfg.assessment_full_refresh_days)
            ).isoformat(),
            "base_packet": prior["packet_digest"],
            "carried": sorted(carried),
            "impact": result["impact"],
        }
    elif not reasons:
        reasons.add("full_packet")
    scan.coverage_details = {
        **meta,
        "ancestry": result["ancestry"],
        "graph": len(result["graphs"]) == 2,
        "extractor": result["extractor"],
        "fallback": sorted(reasons),
        "changes": len(result["changes"]),
    }
