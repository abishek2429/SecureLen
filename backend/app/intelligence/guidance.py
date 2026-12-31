"""Offline deterministic remediation playbooks and secret redaction helpers."""

import re

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*([:=])\s*(['\"]?)[^\s'\",;]{6,}\3"
        ),
        r"\1\2[REDACTED]",
    ),
)

PLAYBOOKS: dict[str, dict] = {
    "sql-injection": {
        "summary": "Replace string-built SQL with parameterized queries or ORM bindings.",
        "steps": [
            "Identify every dynamic query input path referenced by the finding occurrence.",
            "Pass untrusted values through bind parameters instead of interpolation or concatenation.",
            "Allowlist dynamic identifiers (table/column names, sort order) explicitly.",
            "Add a regression test with metacharacter input confirming query structure cannot change.",
        ],
        "verification_hint": "Re-run the covering Semgrep ruleset on a new commit snapshot and confirm zero occurrences.",
    },
    "xss": {
        "summary": "Apply context-appropriate output encoding and avoid unsafe HTML sinks.",
        "steps": [
            "Trace where untrusted input reaches a template, DOM sink or HTTP response.",
            "Use framework auto-escaping or explicit contextual encoding; avoid raw HTML injection.",
            "If rich HTML is required, sanitize with a maintained allowlist sanitizer and enforce CSP.",
            "Add a regression test confirming script/event-handler payloads render inertly.",
        ],
        "verification_hint": "Re-run the covering Semgrep ruleset on a new commit snapshot and confirm zero occurrences.",
    },
    "command-injection": {
        "summary": "Eliminate shell invocation and pass strictly validated arguments as an array.",
        "steps": [
            "Replace shell=True or command-string interpolation with direct argument lists.",
            "Validate user-supplied values against strict allowlists before invoking external commands.",
            "Prefer native language APIs over spawning subprocesses where practical.",
            "Add a regression test verifying shell metacharacters are treated as literal data.",
        ],
        "verification_hint": "Re-run the covering Semgrep ruleset on a new commit snapshot and confirm zero occurrences.",
    },
    "path-traversal": {
        "summary": "Normalize and confine filesystem paths strictly under an approved base directory.",
        "steps": [
            "Reject absolute paths, NUL bytes, backslashes and parent traversal segments.",
            "Resolve the target path canonically and verify containment within the intended root.",
            "Avoid passing user-controlled paths directly to file operations or archives.",
            "Add a regression test covering '../' and symlink escape attempts.",
        ],
        "verification_hint": "Re-run the covering Semgrep ruleset on a new commit snapshot and confirm zero occurrences.",
    },
    "ssrf": {
        "summary": "Restrict outbound requests to explicitly allowlisted hosts, schemes and ports.",
        "steps": [
            "Enforce https/http scheme allowlists and validate resolved destination IPs.",
            "Deny loopback, link-local, metadata and private network ranges unless explicitly required.",
            "Disable automatic redirects or re-validate every redirect destination.",
            "Add a regression test verifying disallowed targets and redirects fail closed.",
        ],
        "verification_hint": "Re-run the covering Semgrep ruleset on a new commit snapshot and confirm zero occurrences.",
    },
    "secret": {
        "summary": "Revoke and rotate the exposed credential and move secrets out of version control.",
        "steps": [
            "Revoke or rotate the exposed secret immediately with its issuing provider.",
            "Remove the hardcoded credential from source and load it from an approved secret store.",
            "Assess whether git history or logs retain the exposed value and document remediation scope.",
            "Verify the rotation and add regression checks preventing credential literals from returning.",
        ],
        "verification_hint": "Re-run complete Gitleaks coverage on the clean commit snapshot and confirm credential rotation.",
    },
    "dependency": {
        "summary": "Upgrade the affected dependency to a patched, verified release and update the lockfile.",
        "steps": [
            "Confirm the affected package and advisory identifier against approved release notes.",
            "Upgrade the dependency to a non-affected pinned version and regenerate the matching lockfile.",
            "Review transitive changes, license obligations and compatibility regressions.",
            "Run the repository test suite and re-run OSV-Scanner on the updated manifest.",
        ],
        "verification_hint": "Re-run OSV-Scanner on a fresh complete snapshot containing the updated lockfile.",
    },
    "generic": {
        "summary": "Review the finding evidence, apply least-privilege remediation and verify with a fresh covering scan.",
        "steps": [
            "Inspect the exact file and line range recorded in the finding occurrences.",
            "Apply the minimal defensive fix addressing the root cause without weakening existing controls.",
            "Add a focused regression test reproducing the defensive requirement.",
            "Re-assess the updated commit with complete covering scanner scope before resolving.",
        ],
        "verification_hint": "Run a fresh complete scan covering the finding's detector and target file.",
    },
}


def redact_secrets(text: str) -> tuple[str, int]:
    """Redact common credential patterns before any optional external model boundary."""
    redactions = 0
    cleaned = text
    for pattern, replacement in SECRET_PATTERNS:
        cleaned, count = pattern.subn(replacement, cleaned)
        redactions += count
    return cleaned, redactions


def select_playbook(scanner: str, category: str, cwe: str | None) -> str:
    lowered = category.lower()
    normalized_cwe = (cwe or "").upper()
    if (
        scanner == "gitleaks"
        or "secret" in lowered
        or "token" in lowered
        or "key" in lowered
    ):
        return "secret"
    if scanner == "osv-scanner":
        return "dependency"
    if normalized_cwe == "CWE-89" or "sql" in lowered:
        return "sql-injection"
    if normalized_cwe == "CWE-79" or "xss" in lowered or "cross-site" in lowered:
        return "xss"
    if normalized_cwe == "CWE-78" or "command" in lowered or "cmd-inject" in lowered:
        return "command-injection"
    if normalized_cwe == "CWE-22" or "traversal" in lowered or "path-inject" in lowered:
        return "path-traversal"
    if normalized_cwe == "CWE-918" or "ssrf" in lowered:
        return "ssrf"
    return "generic"


def build_offline_guidance(
    *,
    scanner: str,
    category: str,
    cwe: str | None,
    advisory_id: str | None,
) -> dict:
    key = select_playbook(scanner, category, cwe)
    playbook = PLAYBOOKS[key]
    limitations = [
        "Offline playbook guidance is generic and does not inspect live repository code.",
        "Advisory text only; no automatic patch is generated or applied.",
    ]
    if key == "generic":
        limitations.append(
            "No specialized playbook matched this finding category or CWE."
        )
    return {
        "playbook_key": key,
        "summary": playbook["summary"],
        "steps": list(playbook["steps"]),
        "verification_hint": playbook["verification_hint"],
        "cwe": cwe,
        "advisory_id": advisory_id,
        "ai_used": False,
        "evidence_grounded": True,
        "limitations": limitations,
    }
