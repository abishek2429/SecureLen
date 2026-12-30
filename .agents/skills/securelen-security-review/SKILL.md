---
name: securelen-security-review
description: Review SecureLen platform changes for authorization, isolation, credential or supply-chain risks.
---

1. Trace the changed flow against docs/SECURITY_MODEL.md from user session through storage and workers. Verify authentication, tenant ownership, GitHub grants and revocation at use.
2. Check credential encryption, rotation, redaction, task serialization and failure paths. Check subprocess arguments, inherited environment, path containment and resource limits.
3. Review dependency provenance, unsafe defaults and unnecessary privileges. Verify cross-user denial and fail-closed behavior with isolated fixtures.
4. Report evidence by file and line, impact, fix and regression test. Separate observed failures from unverified risks and omit secrets.
