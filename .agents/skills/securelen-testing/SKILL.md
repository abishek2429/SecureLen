---
name: securelen-testing
description: Verify SecureLen changes with targeted checks, isolated services and full versus incremental comparisons.
---

1. Choose focused tests for affected contracts using README.md. Use deterministic synthetic Git histories, mocked GitHub and disposable databases. Never reset a shared database.
2. Use only explicitly authorized isolated test applications for dynamic checks. Stop when scope or isolation is unclear.
3. For assessment changes use the comparison protocol in docs/PROJECT_SCOPE.md for full, changed-only, dependency-aware and supported native modes at the same revision with frozen tools, policies and advisory data. Check omissions, exclusions, stale writes, false closures and cost.
4. Run relevant regressions after focused checks. Record commands, counts, failures, skipped checks and mocked versus live dependencies.
