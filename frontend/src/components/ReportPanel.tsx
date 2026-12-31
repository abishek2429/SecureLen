import type { RepositoryReport, ScanBucket } from "../api";
import { Badge, formatTime, StateBanner, shortSha } from "./StatusViews";

function downloadJson(filename: string, payload: unknown) {
	const blob = new Blob([JSON.stringify(payload, null, 2)], {
		type: "application/json",
	});
	const url = URL.createObjectURL(blob);
	const a = document.createElement("a");
	a.href = url;
	a.download = filename;
	a.click();
	URL.revokeObjectURL(url);
}

function BucketCard({ title, bucket }: { title: string; bucket: ScanBucket }) {
	return (
		<div className="rounded-lg border border-slate-200 bg-white p-4">
			<h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
				{title}
			</h3>
			<dl className="mt-3 grid grid-cols-2 gap-y-2 text-sm">
				<dt className="text-slate-600">Total attempts</dt>
				<dd className="text-right font-mono font-semibold">{bucket.total}</dd>
				<dt className="text-slate-600">Completed</dt>
				<dd className="text-right font-mono">{bucket.completed}</dd>
				<dt className="text-slate-600">Complete coverage</dt>
				<dd className="text-right font-mono">{bucket.complete_coverage}</dd>
				<dt className="text-slate-600">Failed / cancelled</dt>
				<dd className="text-right font-mono">
					{bucket.failed} / {bucket.cancelled}
				</dd>
				<dt className="text-slate-600">Fresh confirmed units</dt>
				<dd className="text-right font-mono">{bucket.confirmed_units}</dd>
				<dt className="text-slate-600">Carried units</dt>
				<dd className="text-right font-mono">{bucket.carried_units}</dd>
			</dl>
		</div>
	);
}

export function ReportPanel({
	branchId,
	report,
	onDefectDojoExport,
}: {
	branchId?: string;
	report: RepositoryReport | null;
	onDefectDojoExport?: (branchId: string, tool: string) => void;
}) {
	if (!report) {
		return (
			<StateBanner
				state="unavailable"
				title="Report unavailable"
				detail="Connect or select a repository to generate a tenant-isolated summary report from live backend data."
			/>
		);
	}

	const maxSeverity = Math.max(
		1,
		...Object.values(report.findings.by_severity),
		report.findings.severity_unknown,
	);
	const exportBranch = report.branches.find(
		(b) => b.id === branchId && b.monitoring && !b.missing,
	);

	return (
		<div className="space-y-6">
			<div className="flex flex-wrap items-center justify-between gap-3">
				<div>
					<h2 className="text-lg font-semibold">Repository summary</h2>
					<p className="text-xs text-slate-600">
						Generated {formatTime(report.generated_at)} · Persisted records only
					</p>
				</div>
				<div className="flex flex-wrap gap-2">
					<button
						type="button"
						onClick={() =>
							downloadJson(
								`securelen-report-${report.repository.id.slice(0, 8)}.json`,
								report,
							)
						}
						className="rounded-md bg-blue-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-blue-700"
					>
						Download JSON report
					</button>
					{exportBranch && onDefectDojoExport ? (
						<button
							type="button"
							onClick={() => onDefectDojoExport(exportBranch.id, "semgrep")}
							aria-describedby="export-branch"
							className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-50"
						>
							Export DefectDojo JSON
						</button>
					) : null}
				</div>
			</div>

			{onDefectDojoExport && (
				<p id="export-branch" className="text-sm text-slate-600">
					{exportBranch ? (
						<>
							<strong>DefectDojo export</strong> · Semgrep · {exportBranch.name}
							. Select the monitored branch in Overview.
						</>
					) : (
						"DefectDojo export needs an available monitored branch."
					)}
				</p>
			)}
			<div className="grid gap-4 md:grid-cols-2">
				<BucketCard title="Full assessments" bucket={report.comparison.full} />
				<BucketCard
					title="Incremental assessments"
					bucket={report.comparison.incremental}
				/>
			</div>

			<div className="grid gap-4 md:grid-cols-2">
				<div className="rounded-lg border border-slate-200 bg-white p-4">
					<h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
						Findings by severity ({report.findings.total} total)
					</h3>
					<div className="mt-3 space-y-2">
						{[
							...Object.entries(report.findings.by_severity),
							["UNREPORTED", report.findings.severity_unknown] as const,
						].map(([label, count]) => (
							<div key={label} className="space-y-1">
								<div className="flex justify-between text-xs">
									<span className="font-mono">{label}</span>
									<span className="font-mono font-semibold">{count}</span>
								</div>
								<div className="h-2 rounded bg-slate-100">
									<div
										className="h-2 rounded bg-blue-600"
										style={{ width: `${(count / maxSeverity) * 100}%` }}
									/>
								</div>
							</div>
						))}
					</div>
				</div>

				<div className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
					<div>
						<h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
							Branch revisions
						</h3>
						<div className="mt-2 space-y-2">
							{report.branches.length === 0 ? (
								<p className="text-xs text-slate-500">No branches tracked.</p>
							) : (
								report.branches.map((b) => (
									<div
										key={b.id}
										className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-100 bg-slate-50 px-3 py-2 text-xs"
									>
										<span className="font-mono font-semibold">{b.name}</span>
										<div className="flex flex-wrap items-center gap-2 font-mono">
											<span>Observed commit {shortSha(b.observed_sha)}</span>
											<span>
												Synchronized commit {shortSha(b.synchronized_sha)}
											</span>
											<span>
												Baseline scan ID {shortSha(b.baseline_scan_id)}
											</span>
											{b.stale ? <Badge value="STALE" /> : null}
										</div>
									</div>
								))
							)}
						</div>
					</div>
					<div className="grid grid-cols-2 gap-3 text-xs">
						<div className="rounded border border-slate-100 p-2">
							<div className="text-slate-500">Remediations</div>
							<div className="mt-1 font-mono">
								V:{report.remediations.VERIFIED || 0} P:
								{report.remediations.PENDING || 0} F:
								{report.remediations.FAILED || 0}
							</div>
						</div>
						<div className="rounded border border-slate-100 p-2">
							<div className="text-slate-500">Imported dynamic reports</div>
							<div className="mt-1 font-mono">
								{report.dynamic_assessments.imported_reports} reports (
								{report.dynamic_assessments.live_execution_status})
							</div>
						</div>
					</div>
				</div>
			</div>

			<div className="rounded-lg border border-amber-200 bg-amber-50 p-4 text-xs text-amber-950">
				<h3 className="font-semibold uppercase tracking-wider">
					Recorded limitations
				</h3>
				<ul className="mt-2 list-disc space-y-1 pl-4">
					{report.limitations.map((item) => (
						<li key={item}>{item}</li>
					))}
				</ul>
			</div>
		</div>
	);
}
