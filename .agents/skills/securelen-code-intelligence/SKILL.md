---
name: securelen-code-intelligence
description: Plan or review SecureLen parsing, dependency extraction and graph representation.
---

1. Check docs/OPEN_SOURCE_STRATEGY.md for language support. Prefer existing parsers and extractors on inert snapshots. Never import submitted modules or load executable project configuration.
2. Match docs/DATABASE_DESIGN.md snapshot keys and edge direction. Preserve path, symbol location, extractor version and resolution evidence.
3. Test aliases, cycles, ambiguous imports and unsupported constructs on small fixtures. Record unresolved edges explicitly and signal uncertainty to scope selection. Syntax alone cannot prove runtime reachability.
