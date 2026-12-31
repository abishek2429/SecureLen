# Remediation guidance, optional AI assistance and fix verification

Prompt 14 separates offline remediation guidance and scoped fix retest verification from optional, opt-in AI suggestions behind the existing [`IntelligenceProvider`](../backend/app/ports.py) port. No automatic patching, new dependency or database migration is introduced.

## Configuration

Offline guidance and fix verification work out of the box with zero AI credentials or outbound network access.

To enable optional external suggestions (only when an approved `IntelligenceProvider` adapter is wired in composition code):

- Set `AI_REMEDIATION_ENABLED=true`.
- Set `AI_DATA_POLICY_DIGEST` to the 64-character lowercase SHA-256 digest of the approved data-handling policy.

When disabled or unconfigured, `/suggest` fails closed with HTTP `503` while offline `/guidance` and `/verify` remain available. The default provider is `UnavailableProvider`, which returns `503`.

## Workflow

1. **Offline guidance (`GET /api/v1/remediation/findings/{vulnerability_id}/guidance`)**: returns deterministic, playbook-based remediation steps keyed by scanner (`gitleaks`, `osv-scanner`), CWE or category keywords (`sql-injection`, `xss`, `command-injection`, `path-traversal`, `ssrf`, or `generic`). Always sets `ai_used: false`.
2. **Optional AI suggestion (`POST /api/v1/remediation/findings/{vulnerability_id}/suggest`)**:
   - Requires `AI_REMEDIATION_ENABLED=true` and an exact matching `policy_digest` (`409` on mismatch).
   - Metadata-only by default. Supplying `snippet` requires `external_code_consent: true` (`422` otherwise).
   - Redacts common credential patterns (private keys, AWS keys, GitHub tokens, API keys, Bearer tokens, password/secret/token assignments) before passing context to the provider.
   - Wraps repository metadata and redacted snippet as `untrusted_data` separate from instructions.
   - Strictly validates JSON output (`StructuredSuggestion`) and verifies every entry in `evidence_references` matches known finding/occurrence/scan/file/advisory/CWE identifiers (`503` fail-closed on unparseable or ungrounded output).
   - Persists a `PENDING` remediation record with `source: "AI_ASSISTED"`, `auto_applied: false` and an explicit disclaimer. Never patches code or resolves findings.
   - Logs sanitized audit events (`intelligence.suggestion_created`, `intelligence.suggestion_rejected`, `intelligence.suggestion_unavailable`) without raw snippets or provider text.
3. **Scoped offline fix retest (`POST /api/v1/remediation/findings/{vulnerability_id}/verify`)**:
   - Checks six explicit conditions against `verification_scan_id`: `scan_belongs_to_branch`, `scan_chronology`, `scan_completed_and_complete`, `tool_covered`, `file_in_scope` (requiring [a current receipt, detector and fresh targets](FULL_ASSESSMENT.md#using-evidence-for-a-retest)) and `finding_absent`.
   - Returns `VERIFIED_FIXED` only when all six pass (sets linked remediation `VERIFIED`; resolves finding only if `resolve_if_verified: true` is explicitly sent).
   - Returns `STILL_PRESENT` when the same evidence checks pass and the finding is reobserved (marks remediation `FAILED`, updates `last_scan_id` chronologically, reopens `RESOLVED → REOPENED`).
   - Returns `INCONCLUSIVE` for partial, failed, limited, older, wrong-branch or out-of-scope scans without altering finding or remediation state.
   - Writes `verification.retest_recorded` with check flags and fixed limitation codes. Free-text retest notes are excluded. A foreign verification scan yields `scan_not_found` with no commit SHA.

## Limitations

- No external LLM SDK or live model endpoint is installed or configured; `UnavailableProvider` is the default adapter. Tests inject a fake `IntelligenceProvider` behind the port protocol.
- Regex secret redaction catches common credential shapes only; it cannot guarantee complete detection of arbitrary secret formats.
- Automated scanning on connected repositories (Prompts 08/11) and controlled dynamic verification (Prompt 15) remain separate phases.
