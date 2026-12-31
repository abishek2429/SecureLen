# SecureLen user guide and demonstration script

## User journey

1. **Create an account and sign in**: Open the web console (`http://localhost:5173` locally or the configured HTTPS origin behind production ingress). Register with a 12+ character password and sign in. Access tokens stay in memory only; refresh uses an HttpOnly SameSite=Strict cookie.
2. **Create a project**: From **Overview**, create a named project. Projects strictly isolate repositories, scans, findings, reviews and reports.
3. **Connect GitHub & select a repository**: Open **Settings** to check whether the GitHub App is configured. Select **Connect GitHub** and authorize the App. Install it on authorized test repositories if needed. After each redirect, check the active project and reopen **Settings**. Choose the installation, repository and monitoring branch, then explicitly confirm your authority and select **Connect repository**. The App must have access and you must have repository administrator permission. See [GitHub setup](GITHUB_INTEGRATION.md).
4. **Synchronize and follow progress**: Connection queues the first synchronization. In **Overview**, select a monitored branch and use **Refresh status** to check progress. **Synchronize branch** queues a manual refresh. **Request full review** requires an available synchronized snapshot at the observed head and a [configured evidence reviewer](FULL_ASSESSMENT.md). Inspect **Commits & Scans** to keep observed GitHub heads, synchronized commits, attempted scans and trusted branch baselines distinct. A stale banner warns when observed and synchronized SHAs diverge.
5. **Inspect findings (Blue Team)**: Open **Findings** to view deterministic `P1`–`P4` priorities, severities (unreported stays separate), lifecycle status and occurrence counts. Click **Inspect** to view:
   - chronological occurrence timeline across commits
   - offline remediation playbooks (`No AI used`)
   - lifecycle status transitions (`RESOLVED` requires a complete, covering, non-limited scan with zero observations)
   - remediation recording and offline scoped fix retests (`VERIFIED_FIXED`, `STILL_PRESENT` or `INCONCLUSIVE`)
6. **Coordinate Red Team reviews**: On **Red Team**, review approval-gated static evidence reviews and import-graph candidate traces. Pending requests require explicit approval before executing on `securelen.red`; denials dispatch no jobs.
7. **Inspect dependencies**: Open **Dependencies** to explore the persisted static import graph (accessible node buttons + SVG diagram + filterable edge table). Gaps and truncation banners appear explicitly when parsers cannot resolve an import or when the graph has not been prepared.
8. **Generate reports and exports**: Open **Report** to inspect real `full` vs `incremental` scan counts, severity breakdowns, branch state contracts and recorded limitations. Download the tenant-isolated JSON report or an isolated one-way DefectDojo JSON export (`close_old_findings: false`).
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
