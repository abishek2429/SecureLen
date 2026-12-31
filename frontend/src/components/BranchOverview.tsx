import type { RepositoryReport, SyncStatus } from "../api";
import { Icon } from "./Icon";
import { Badge, StateBanner, shortSha } from "./StatusViews";

export function BranchOverview({
	report,
	sync,
	branch,
	selectBranch,
	busy,
	request,
	refresh,
}: {
	report: RepositoryReport;
	sync: SyncStatus;
	branch?: RepositoryReport["branches"][number];
	selectBranch: (name: string) => void;
	busy: boolean;
	request: (operation: "sync" | "review") => void;
	refresh: () => void;
}) {
	const snapshot = sync.branches.find((b) => b.branch === branch?.name);
	const { full, incremental } = report.comparison;
	const counts = [
		["Findings tracked", report.findings.total, "findings"],
		["Scans recorded", full.total + incremental.total, "report"],
		[
			"Imported dynamic reports",
			report.dynamic_assessments.imported_reports,
			"dependencies",
		],
	] as const;
	return (
		<>
			<dl className="metrics">
				{counts.map(([label, value, icon]) => (
					<div className="panel" key={label}>
						<dt>
							<Icon name={icon} />
							{label}
						</dt>
						<dd>{value}</dd>
					</div>
				))}
			</dl>
			<section className="panel space-y-5">
				<div className="flex flex-wrap items-center justify-between gap-3">
					<h2 className="text-lg font-semibold">Branch status</h2>
					<button
						type="button"
						className="inline-flex items-center gap-2 rounded text-sm font-semibold text-blue-700"
						disabled={busy}
						onClick={refresh}
					>
						<Icon name="refresh" size={16} />
						Refresh status
					</button>
				</div>
				{branch ? (
					<>
						<label className="flex flex-wrap items-center gap-3 text-sm font-medium">
							Monitored branch
							<select
								className="rounded-lg border border-slate-300 px-3 py-2"
								value={branch.name}
								onChange={(e) => selectBranch(e.target.value)}
							>
								{report.branches
									.filter((b) => b.monitoring && !b.missing)
									.map((b) => (
										<option key={b.id}>{b.name}</option>
									))}
							</select>
						</label>
						<dl className="revisions">
							<div>
								<dt>Observed commit</dt>
								<dd>{shortSha(branch.observed_sha)}</dd>
							</div>
							<div>
								<dt>Synchronized commit</dt>
								<dd>
									{branch.synchronized_sha
										? shortSha(branch.synchronized_sha)
										: "Unavailable"}
								</dd>
							</div>
							<div>
								<dt>Trusted baseline scan ID</dt>
								<dd>
									{branch.baseline_scan_id
										? shortSha(branch.baseline_scan_id)
										: "Not established"}
								</dd>
							</div>
						</dl>
						{branch.stale && (
							<StateBanner
								state="stale"
								title="Observed and synchronized commits differ"
								detail="Synchronize the branch to get the latest revision."
							/>
						)}
						{snapshot?.limited && (
							<StateBanner
								state="partial"
								title="The synchronized snapshot has limited coverage"
							/>
						)}
						<div className="flex flex-wrap gap-3">
							<button
								type="button"
								disabled={busy || !snapshot?.ready_for_assessment}
								onClick={() => request("review")}
								className="primary"
							>
								Request full review
							</button>
							<button
								type="button"
								disabled={busy}
								onClick={() => request("sync")}
								className="rounded-lg border border-slate-300 px-4 py-2 text-sm font-semibold hover:bg-slate-50"
							>
								Synchronize branch
							</button>
						</div>
						<p className="text-sm text-slate-600">
							{snapshot?.ready_for_assessment
								? "Full review requires signed evidence from a configured reviewer."
								: "Full review needs an available snapshot of the observed commit. Refresh after synchronization."}
						</p>
					</>
				) : (
					<StateBanner
						state="unavailable"
						title="No monitored branch is available"
					/>
				)}
				<div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4">
					<p role="status" className="text-sm text-slate-600">
						Latest synchronization · {sync.latest?.status ?? "No jobs recorded"}
						{sync.latest?.failure_code && ` · ${sync.latest.failure_code}`}
					</p>
					<Badge value={report.repository.status} />
				</div>
			</section>
		</>
	);
}
