---
name: smart-context
description: Locate relevant code before editing an unfamiliar area.
---

Start with a current map or git ls-files and rg -n -F for the symbol. Follow definitions, imports, callers and tests. Read nearby ranges first. Skip dependencies, generated files and builds unless implicated. Expand to config, dynamic dispatch and history if evidence conflicts.
