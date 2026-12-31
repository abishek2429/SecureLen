"""Strict contracts, target containment and ZAP report sanitization."""

import hashlib
import ipaddress
import json
import re
from datetime import datetime
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.enums import Severity

MAX_REPORT_BYTES = 1_048_576
MAX_ALERTS = 500
MAX_INSTANCES = 50
ALLOWED_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
)
RISK_TO_SEVERITY: dict[str, Severity] = {
    "0": Severity.INFO,
    "1": Severity.LOW,
    "2": Severity.MEDIUM,
    "3": Severity.HIGH,
}
CONFIDENCE_LABELS: dict[str, str] = {
    "0": "FALSE_POSITIVE",
    "1": "LOW",
    "2": "MEDIUM",
    "3": "HIGH",
    "4": "USER_CONFIRMED",
}

HexDigest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
AuthRef = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=120,
        pattern=r"^[A-Za-z0-9._:/-]+$",
    ),
]


def _default_port(scheme: str, port: int | None) -> int:
    if port is not None:
        return port
    return 443 if scheme == "https" else 80


def validate_authorized_origin(raw: str) -> str:
    """Validate a canonical http(s) origin with no credentials, path, query or metadata IP."""
    if not raw or "*" in raw or any(ch.isspace() for ch in raw):
        raise ValueError("Invalid target origin")
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Target origin must use http or https with explicit host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("Credentials, query strings and fragments are prohibited")
    if parts.path not in ("", "/"):
        raise ValueError("Target origin must not contain a path")
    host = parts.hostname.lower()
    if host == "metadata.google.internal":
        raise ValueError("Metadata host is prohibited")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and ip.is_link_local:
        raise ValueError("Link-local/metadata addresses are prohibited")
    port = parts.port
    canonical = f"{parts.scheme}://{host}" + (
        f":{port}"
        if port is not None and port != _default_port(parts.scheme, None)
        else ""
    )
    if raw.rstrip("/") != canonical:
        raise ValueError("Origin must be canonical (lowercase host, no trailing path)")
    return canonical


def check_uri_contained(uri: str, target_origin: str) -> tuple[str, str]:
    """Verify URI matches exact target_origin (scheme, host, port). Return (origin, path)."""
    parts = urlsplit(uri)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URI must use http or https with host")
    if parts.username or parts.password or parts.fragment:
        raise ValueError("URI must not contain credentials or fragments")
    target = urlsplit(target_origin)
    uri_port = _default_port(parts.scheme, parts.port)
    target_port = _default_port(target.scheme, target.port)
    if (
        parts.scheme != target.scheme
        or parts.hostname.lower() != target.hostname.lower()
        or uri_port != target_port
    ):
        raise ValueError("URI escapes authorized target origin")
    path = parts.path or "/"
    if len(path) > 512 or "\x00" in path:
        raise ValueError("Invalid URI path")
    return target_origin, path


def configured(cfg) -> bool:
    return bool(
        cfg.dynamic_import_enabled
        and re.fullmatch(r"[0-9a-f]{64}", cfg.dynamic_policy_digest)
        and cfg.dynamic_allowed_origins
    )


class StrictInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class BudgetInput(StrictInput):
    max_requests: int = Field(ge=1, le=50000)
    max_duration_seconds: int = Field(ge=1, le=3600)
    redirects_allowed: Literal[False] = False


class ImportLabReportRequest(StrictInput):
    branch_id: UUID
    execution_mode: Literal["LAB_REPORT_IMPORT"] = "LAB_REPORT_IMPORT"
    authorization_ref: AuthRef
    policy_digest: HexDigest
    target_origin: str
    authorized_at: datetime
    expires_at: datetime
    budgets: BudgetInput
    report_json: str = Field(min_length=2, max_length=MAX_REPORT_BYTES)

    @field_validator("target_origin")
    @classmethod
    def check_origin(cls, value: str) -> str:
        return validate_authorized_origin(value)


class SanitizedAlert(BaseModel):
    plugin_id: str
    name: str
    severity: Severity
    confidence_label: str
    cwe: str | None
    method: str
    path: str
    param: str | None
    instance_digest: str


class DynamicAssessmentView(BaseModel):
    id: UUID
    repository_id: UUID
    branch_id: UUID
    requested_by_id: UUID
    execution_mode: Literal["LAB_REPORT_IMPORT"]
    status: Literal["IMPORTED", "REJECTED"]
    authorization_ref: str
    policy_digest: str
    target_origin: str
    authorized_at: datetime
    expires_at: datetime
    budgets: dict
    tool_name: str
    tool_version: str
    report_digest: str
    alert_count: int
    sanitized_alerts: list[SanitizedAlert]
    limitations: list[str]
    created_at: datetime


class DynamicAssessmentPage(BaseModel):
    items: list[DynamicAssessmentView]
    total: int
    limit: int
    offset: int


def parse_and_sanitize_zap_report(
    raw_json: str, target_origin: str
) -> tuple[str, str, list[dict]]:
    """Parse bounded ZAP JSON, enforce origin containment and drop raw evidence/secrets."""
    raw_bytes = raw_json.encode("utf-8")
    if len(raw_bytes) > MAX_REPORT_BYTES:
        raise ValueError("report_too_large")
    report_digest = hashlib.sha256(raw_bytes).hexdigest()
    doc = json.loads(raw_bytes)
    if not isinstance(doc, dict):
        raise TypeError("invalid_report")
    version = str(doc.get("@version") or "unknown")[:40]
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,40}", version):
        raise ValueError("invalid_tool_version")
    sites = doc.get("site")
    if not isinstance(sites, list) or not sites:
        raise ValueError("missing_sites")

    sanitized: list[dict] = []
    for site in sites:
        if not isinstance(site, dict):
            raise TypeError("invalid_site")
        site_name = site.get("@name")
        if not isinstance(site_name, str):
            raise TypeError("invalid_site_origin")
        check_uri_contained(site_name, target_origin)
        alerts = site.get("alerts") or []
        if not isinstance(alerts, list):
            raise TypeError("invalid_alerts")
        for alert in alerts:
            if not isinstance(alert, dict):
                raise TypeError("invalid_alert")
            plugin_id = str(alert.get("pluginid") or "").strip()[:32]
            name = str(alert.get("alert") or alert.get("name") or "").strip()[:200]
            if not plugin_id or not name:
                raise ValueError("missing_alert_identity")
            risk = str(alert.get("riskcode") or "0")
            severity = RISK_TO_SEVERITY.get(risk, Severity.INFO)
            conf = CONFIDENCE_LABELS.get(str(alert.get("confidence") or "0"), "UNKNOWN")
            raw_cwe = str(alert.get("cweid") or "").strip()
            cwe = f"CWE-{raw_cwe}" if raw_cwe.isdigit() and int(raw_cwe) > 0 else None
            instances = alert.get("instances") or []
            if not isinstance(instances, list) or len(instances) > MAX_INSTANCES:
                raise ValueError("invalid_instances")
            for inst in instances:
                if not isinstance(inst, dict):
                    raise TypeError("invalid_instance")
                uri = inst.get("uri")
                if not isinstance(uri, str):
                    raise TypeError("missing_instance_uri")
                origin, path = check_uri_contained(uri, target_origin)
                method = str(inst.get("method") or "GET").upper()
                if method not in ALLOWED_METHODS:
                    method = "UNKNOWN"
                param_raw = str(inst.get("param") or "").strip()[:100]
                param = (
                    param_raw
                    if re.fullmatch(r"[A-Za-z0-9._-]{1,100}", param_raw)
                    else None
                )
                inst_digest = hashlib.sha256(
                    f"{plugin_id}\0{origin}\0{method}\0{path}\0{param or ''}".encode()
                ).hexdigest()
                if len(sanitized) >= MAX_ALERTS:
                    raise ValueError("too_many_alerts")
                sanitized.append(
                    {
                        "plugin_id": plugin_id,
                        "name": name,
                        "severity": severity.value,
                        "confidence_label": conf,
                        "cwe": cwe,
                        "method": method,
                        "path": path,
                        "param": param,
                        "instance_digest": inst_digest,
                    }
                )
    return version, report_digest, sanitized
