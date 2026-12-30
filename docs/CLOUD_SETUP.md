# Development setup report

Historical assessment at ca9d719. Phase 1 (049acb5) subsequently added FastAPI and React. Use the README for current setup and checks, including pytest, Ruff, Vitest, Biome and TypeScript.

Debian 13 x86_64, workspace-write sandbox, managed home, network available for the tested public sources. Python 3.12.14, Node 24.22.3, npm 11.19.1, Java 21.0.13, uv 0.13.9 and Playwright 1.62.0 are image tools. No project runtime was selected at baseline.

| Tool or skill | Status | Version | Configuration location | Verification |
|---|---|---|---|---|
| Git, ripgrep, jq, gh | Already available | 2.56.1, 15.2.0, 1.7, 2.46.0 | PATH | Version checks and gh auth status |
| GitHub | Already available | managed | existing connector | SecureLen visible via repository listing. PR, commit comparison, Actions logs and issue tools exposed. No writes tested |
| RTK OSS | Installed and verified | 1.4.0 | scripts/cloud-setup.sh, external cache | Release SHA-256 and checksums.txt match. Fresh download, cached repeat, corruption rejection and Git checks |
| Twelve requested SecureLen skills | Installed and verified | local | .agents/skills | CLI discovery and YAML validation |
| Caveman adaptation | Installed and verified | 95227c7c981aa64e97c2398cb3d704e2612fe4b7 | .agents/skills/caveman | Official installer staged JuliusBrussee/caveman skills/caveman. Compared pinned source. Retained MIT notice, omitted persistence and hooks |
| exec-plan, fix-finding, gh-fix-ci, gh-address-comments | Installed and verified | local | .agents/skills | Independent lightweight workflows discovered. No upstream executables |
| skill-creator, skill-installer, openai-docs | Already available | Codex 0.172.0-alpha.2 | CLI system skills | skills/list in temporary writable profile. Managed chat exposure can differ |
| Context7 | Requires manual activation | managed | plugin directory | Listed resolve-library-id and query-docs. No live query |
| Serena, CodeGraph | Skipped because redundant | source review | none | No source symbols. Prefer Serena for LSP references and edits once supported code exists. Choose CodeGraph instead for cross-module call graphs and impact, using incremental sync |
| OpenAI Developer Docs MCP | Skipped because redundant | — | none | No OpenAI API integration |
| Official Plugin Eval | Unsupported in this cloud environment | openai/plugins e9ae26d8 | plugins/plugin-eval/skills/plugin-eval upstream | Source located, no active evaluator. Used local smoke checks only |
| security-threat-model, security-diff-scan | Skipped because redundant | upstream | local threat-modeling and incremental-security-analysis | Overlap with local scope |
| security-best-practices, security-ownership-map | Skipped because redundant | upstream | secure-code-review covers general controls | No framework or meaningful ownership history |
| Stack-specific tools and extra scanners | Skipped because redundant | — | none added | No manifests, CI, code, containers or test suites |

## Use and persistence

Keep the new files in the checkout through normal review. A fresh checkout needs the changes incorporated first. Start a new task there to reload instructions and skills. No global configuration changed. Cross-task cache survival is unverified.

Run `sh scripts/cloud-setup.sh` from the repository for offline prerequisite checks. For optional RTK, run `sh scripts/cloud-setup.sh --rtk` once per cache or append that line to an existing environment setup script if available. It reuses the verified archive. Use a private writable XDG_CACHE_HOME outside the repository if needed. No hook, proxy, separate Codex installation or PATH edit. The pin checks integrity against GitHub release metadata, not independent publisher identity.

Use the printed binary path followed by `git status -uall` or `git log -1`. During setup these reduced stdout from 917 to 773 and 151 to 52 bytes respectively. Results depend on state. Prefer native short status for small changes. Use raw commands for diagnostics, audits and security evidence. No package or build measurements were possible.

Connect Context7 in the plugin directory if needed, then verify both tools appear. Resolve a public library by name and query its pinned version only when required. For a separate writable Codex CLI profile without the plugin, the alternative is `codex mcp add context7 --url https://mcp.context7.com/mcp --bearer-token-env-var CONTEXT7_API_KEY` with an existing key supplied securely through the environment. Restart and verify with `codex mcp list` and a public lookup. Do not configure both. Local CLI MCP list was empty. Cloud connectors are separate.

For PRs compare trusted revisions, inspect affected files and outstanding threads. Match Actions jobs to the head SHA. Read issues through GitHub and change them only on request. No live PR or failing job was required for setup.

## Selection notes

- openai/skills at 49f948fa marks itself deprecated. Checked skills/.system and skills/.curated. No exact exec-plan there. GitHub originals assume extra CLI access or helper scripts. Use existing connector permissions. No additional skills.sh mirror needed.
- openai/codex-security at 87b3e604 has plugins/codex-security/skills/{security-diff-scan,fix-finding}. Full plugin workflows rely on shared references or runtime facilities. Local guidance does not provide that runtime.
- Reassess Ruff, Pyright, Bandit, pip-audit and Pytest for Python, or ESLint, Prettier, tsc, npm audit, Vitest, Jest and Playwright for JS projects. Prefer existing commands. Evaluate Semgrep, Gitleaks, Trivy, OSV-Scanner and CodeQL against actual code, secrets risk, artifacts and CI. rg --files covers current fd needs.

## Rollback

Revert the setup commit after checking for later edits. Preserve the Phase 1 instructions in AGENTS.md. Remove the external securelen/rtk-1.4.0 cache if no longer used. Undo any setup line or connection you added manually. No application files or global settings need restoration.

## Project skill discovery

Open SecureLen as the project root. A parent workspace can miss nested skills and AGENTS.md. In a parent chat, request “Read SecureLen/AGENTS.md and apply the relevant skill.” For a direct check, ask “Use $smart-debug to diagnose skill discovery and name the file you used.”

Run `python3 scripts/check-skills.py` from the checkout or `python3 SecureLen/scripts/check-skills.py` from its parent. Requires the Codex CLI with app-server skills/list. It uses a temporary profile and the checkout directory regardless of where you run it. A temporary PATH alias warning is harmless if discovery succeeds. This verifies repository discovery only. Desktop visibility, user settings and actual chat selection can differ. The fallback in AGENTS.md applies when that file is read.
