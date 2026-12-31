import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import App from "./App";
import { isSafeGitHubRedirect, type RepositoryReport } from "./api";
import { BranchOverview } from "./components/BranchOverview";
import { DependencyGraph } from "./components/DependencyGraph";
import { ReportPanel } from "./components/ReportPanel";
import { StateBanner } from "./components/StatusViews";

const report: RepositoryReport = {
	generated_at: "2026-12-31T00:00:00Z",
	repository: {
		id: "12345678-1234-1234-1234-123456789abc",
		project_id: "p1",
		url: "https://example.invalid/repo",
		default_branch: "Dev",
		status: "CONNECTED",
		awaiting_initial_assessment: false,
	},
	branches: [
		{
			id: "b1",
			name: "Dev",
			monitoring: true,
			missing: false,
			observed_sha: "b".repeat(40),
			synchronized_sha: "a".repeat(40),
			baseline_scan_id: "s1",
			stale: true,
		},
	],
	comparison: {
		full: {
			total: 1,
			completed: 1,
			complete_coverage: 1,
			failed: 0,
			cancelled: 0,
			confirmed_units: 10,
			carried_units: 0,
		},
		incremental: {
			total: 1,
			completed: 1,
			complete_coverage: 1,
			failed: 0,
			cancelled: 0,
			confirmed_units: 2,
			carried_units: 8,
		},
	},
	findings: {
		total: 3,
		by_status: { OPEN: 2, CONFIRMED: 1 },
		by_severity: { CRITICAL: 0, HIGH: 2, MEDIUM: 0, LOW: 0, INFO: 0 },
		severity_unknown: 1,
	},
	red_team_reviews: { COMPLETED: 1 },
	remediations: { VERIFIED: 1, PENDING: 0, FAILED: 0 },
	dynamic_assessments: {
		imported_reports: 1,
		sanitized_alerts: 2,
		live_execution_status: "deferred",
	},
	limitations: ["Persisted records only."],
};

describe("SecureLen dashboard", () => {
	it("renders unauthenticated sign-in shell without demo statistics", () => {
		const html = renderToStaticMarkup(<App />);
		expect(html).toContain("SecureLen");
		expect(html).toContain("Sign in");
		expect(html).toContain('autoComplete="username"');
		expect(html).toContain('autoComplete="current-password"');
		expect(html).toContain('aria-label="Show password"');
		expect(html).not.toContain("Findings tracked");
	});

	it("renders accessible loading, empty, unavailable, error, partial and stale states", () => {
		for (const state of [
			"loading",
			"empty",
			"unavailable",
			"error",
			"partial",
			"stale",
		] as const) {
			const html = renderToStaticMarkup(
				<StateBanner state={state} title={`State ${state}`} />,
			);
			expect(html).toContain(`data-state="${state}"`);
			expect(html).toContain(`State ${state}`);
			expect(html).toContain(
				state === "error" ? 'role="alert"' : 'role="status"',
			);
		}
	});

	it("renders dependency graph unavailable, gaps and real edges", () => {
		expect(renderToStaticMarkup(<DependencyGraph data={null} />)).toContain(
			"Dependency graph unavailable",
		);
		const missing = renderToStaticMarkup(
			<DependencyGraph
				data={{
					available: false,
					branch_id: "b1",
					branch_name: "Dev",
					commit_sha: "a".repeat(40),
					extractor: "v1",
					parsed: 0,
					gaps: {},
					nodes: [],
					edges: [],
					truncated: false,
					reason: "import_graph_not_prepared",
				}}
			/>,
		);
		expect(missing).toContain("import_graph_not_prepared");

		const loaded = renderToStaticMarkup(
			<DependencyGraph
				data={{
					available: true,
					branch_id: "b1",
					branch_name: "Dev",
					commit_sha: "a".repeat(40),
					extractor: "v1",
					parsed: 2,
					gaps: { dynamic_import: 1 },
					nodes: [
						{ path: "app.py", language: "python" },
						{ path: "db.py", language: "python" },
					],
					edges: [{ source: "app.py", target: "db.py", line: 4 }],
					truncated: true,
					reason: null,
				}}
			/>,
		);
		expect(loaded).toContain("app.py");
		expect(loaded).toContain("db.py");
		expect(loaded).toContain("dynamic_import (1)");
		expect(loaded).toContain("truncated");
	});

	it("renders tenant-isolated report comparison and limitations", () => {
		expect(renderToStaticMarkup(<ReportPanel report={null} />)).toContain(
			"Report unavailable",
		);
		const html = renderToStaticMarkup(<ReportPanel report={report} />);
		expect(html).toContain("Full assessments");
		expect(html).toContain("Incremental assessments");
		expect(html).toContain("UNREPORTED");
		expect(html).toContain("STALE");
		expect(html).toContain("deferred");
		expect(html).toContain("Persisted records only.");
	});

	it("uses repository totals beyond one scan page and keeps missing baselines explicit", () => {
		const branch = { ...report.branches[0], baseline_scan_id: null };
		const html = renderToStaticMarkup(
			<BranchOverview
				report={{
					...report,
					comparison: {
						...report.comparison,
						full: { ...report.comparison.full, total: 70 },
					},
				}}
				branch={branch}
				sync={{ counts: {}, latest: null, branches: [] }}
				busy={false}
				request={() => {}}
				refresh={() => {}}
				selectBranch={() => {}}
			/>,
		);
		expect(html).toContain("<dd>71</dd>");
		expect(html).toContain("Not established");
		expect(html).toContain('data-state="stale"');
		expect(html).toMatch(/<button[^>]*disabled=""[^>]*>Request full review/);
	});
	it("identifies the selected export branch and withholds the action for a missing branch", () => {
		const branch = { ...report.branches[0], id: "b2", name: "release" };
		function view(missing: boolean) {
			return renderToStaticMarkup(
				<ReportPanel
					report={{
						...report,
						branches: [...report.branches, { ...branch, missing }],
					}}
					branchId="b2"
					onDefectDojoExport={() => {}}
				/>,
			);
		}
		expect(view(false)).toContain("Semgrep · release");
		expect(view(true)).not.toContain("Export DefectDojo JSON");
	});
	it("validates GitHub redirect URLs strictly", () => {
		expect(
			isSafeGitHubRedirect("https://github.com/login/oauth/authorize?state=x"),
		).toBe(true);
		expect(
			isSafeGitHubRedirect(
				"https://github.com/apps/securelen/installations/new",
			),
		).toBe(true);
		expect(
			isSafeGitHubRedirect("http://github.com/login/oauth/authorize"),
		).toBe(false);
		expect(isSafeGitHubRedirect("https://evil.example/github.com")).toBe(false);
		expect(isSafeGitHubRedirect("https://user:pw@github.com/login")).toBe(
			false,
		);
		expect(isSafeGitHubRedirect("javascript:alert(1)")).toBe(false);
	});
});
