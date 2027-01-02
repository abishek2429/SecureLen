# SecureLen user guide and demonstration script

## Navigating the workspace

Use the sidebar to select a project, repository and view. On a narrow screen, **Workspace menu** opens these controls. Press Escape to close the menu and return to its button. Keyboard users can follow **Skip to content**. Changing views moves focus to the main content.

## Using multiple tabs

Use the same address in every tab. Active tabs in the same browser profile share sign-out. Signing in to a different account clears the previous workspace in other active tabs. Save in-progress edits before switching accounts. If a tab was suspended or your browser lacks cross-tab support, reload it to check the current session.

## Recovering from an interruption

- If the dashboard reports a rate limit, wait for the retry control to become available. Choose **Retry session check** if sign-in status is unclear. A lost refresh response may require signing in again.
- Retry a failed list or repository read in place. **Stale** means the displayed data comes from an earlier successful read. Refresh it before making decisions. Profile and project drafts stay in memory during retries. Reloading, signing out or switching accounts clears them.
- If a save is unconfirmed, check its result before submitting again. **Check projects** reads the latest 100 active projects. A matching name alone cannot prove which request created the project. **Check saved profile** displays the name on the server and keeps your draft. **Check finding** reloads the finding while preserving your rationale or remediation text in the open panel. Closing the panel discards the draft. For other actions inspect the relevant status or history first.
- If sign-out is unconfirmed, stay at the browser and retry sign-out once service returns.

## User journey

1. **Create an account and sign in**: Open the web console (`http://localhost:5173` locally or the configured HTTPS origin behind production ingress). Register with a 12+ character password and sign in. Access tokens stay in memory only; refresh uses an HttpOnly SameSite=Strict cookie.
2. **Create a project**: From **Overview**, create a named project. Use **Create another project** for subsequent projects. Each project groups its repositories, scans, findings, reviews and reports.
3. **Connect GitHub & select a repository**: Open **Settings** to check whether the GitHub App is configured. Select **Connect GitHub** and authorize the App. Install it on authorized test repositories if needed. After each redirect, check the active project and reopen **Settings**. Choose the installation, repository and monitoring branch, then explicitly confirm your authority and select **Connect repository**. The App must have access and you must have repository administrator permission. See [GitHub setup](GITHUB_INTEGRATION.md).
4. **Synchronize and follow progress**: Connection queues the first synchronization. In **Overview**, select a monitored branch and use **Refresh status** to check progress. **Synchronize branch** queues a manual refresh. **Request full review** requires an available synchronized snapshot at the observed head and a [configured evidence reviewer](FULL_ASSESSMENT.md). **Branch status** distinguishes the observed commit, synchronized commit and trusted baseline scan ID. The stale warning applies to the selected branch. A synchronized revision still needs complete evidence before it can become a baseline. The latest synchronization job and totals are repository-wide. **Commits & Scans** lists up to 50 recent scans and 50 commits. Always check coverage alongside completion status.
5. **Inspect findings (Blue Team)**: Open **Findings** to view deterministic `P1`–`P4` priorities, severities (unreported stays separate), lifecycle status and occurrence counts. **Filter findings** searches the loaded records (up to 100) by category, scanner, severity, status or priority. The tracked total includes all repository findings. A filter with no matches says nothing about security coverage. **Inspect** moves focus to details. Press Escape or **Close** to return to the originating button after any pending action finishes. Details include
   - chronological occurrence timeline across commits
   - offline remediation playbooks (`No AI used`)
   - lifecycle status transitions (`RESOLVED` requires a complete, covering, non-limited scan with zero observations)
   - remediation recording and offline scoped fix retests (`VERIFIED_FIXED`, `STILL_PRESENT` or `INCONCLUSIVE`)
6. **Coordinate Red Team reviews**: On **Red Team**, review approval-gated static evidence reviews and import-graph candidate traces. Pending requests require explicit approval before executing on `securelen.red`; denials dispatch no jobs.
7. **Inspect dependencies**: Open **Dependencies** to explore the persisted static import graph (accessible node buttons + SVG diagram + filterable edge table). Gaps and truncation banners appear explicitly when parsers cannot resolve an import or when the graph has not been prepared.
8. **Generate reports and exports**: Open **Report** to inspect real `full` vs `incremental` scan counts, severity breakdowns, branch state contracts and recorded limitations. **Download JSON report** includes the repository summary. **Export DefectDojo JSON** uses Semgrep and the monitored branch selected in **Overview**. Check the branch shown before exporting. The button requires an available monitored branch and the export keeps `close_old_findings` disabled.
9. **Manage settings**: Update your display name or review GitHub App connection status under **Settings**.

The [automated browser journey](EVALUATION_AND_HARDENING.md#browser-journey) exercises this workflow with synthetic evidence. When checking a fix, select the intended scan and remediation. The result stays visible after the finding refreshes. Selecting a different scan or remediation hides the previous result.

## Reproducible local demonstration script

No fabricated demo data is seeded into the UI. To demonstrate the full implemented pipeline reproducibly from a fresh checkout:

```sh
# 1. Run backend integration tests covering full E2E workflow (disposable PostgreSQL & Redis)
cd backend
SECURELEN_TEST_POSTGRES=1 uv run pytest -q tests/test_e2e_hardening.py

# 2. Run the deterministic Python + TypeScript scope-selection benchmark
uv run python ../scripts/benchmark_comparison.py

# 3. Generate a CycloneDX 1.5 SBOM from locked dependencies
python3 ../scripts/generate_sbom.py | head -n 40

# 4. Run frontend lint, SSR tests and production build
cd ../frontend
npm run lint && npm test && npm run build
```

For an interactive browser walkthrough, start PostgreSQL/Redis (`docker compose up -d --wait`), apply migrations (`cd backend && uv run alembic upgrade head`), start the FastAPI server (`uv run uvicorn app.main:app --reload --no-access-log`) and start Vite (`cd frontend && npm run dev`).
