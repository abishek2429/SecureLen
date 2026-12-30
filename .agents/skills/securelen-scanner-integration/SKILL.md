---
name: securelen-scanner-integration
description: Design or review a SecureLen scanner adapter, report importer or worker boundary.
---

1. Read docs/SCANNER_ARCHITECTURE.md and inspect app/ports.py under backend. Check tool and rule approvals.
2. Use the supported CLI or API with a pinned version and structured output. Restrict arguments, paths, environment, time, memory, network and output in an isolated worker. Disable project plugins and auto-discovery.
3. Validate the report as hostile input. Redact evidence before persistence. Keep credentials out of inputs, logs and errors.
4. Test findings, clean results, exclusions, malformed reports, timeouts and partial output. Record actual coverage and prevent incomplete results from publishing a baseline.
