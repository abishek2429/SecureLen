import { type FormEvent, type RefObject, useState } from "react";
import type {
	ApiError,
	FindingDetail,
	FixVerifyResponse,
	GuidanceResponse,
	ScanRow,
} from "../api";
import { RetryButton, useRetryDelay } from "./Recovery";
import { Badge, formatTime, StateBanner, shortSha } from "./StatusViews";

export function FindingDrawer({
	drawerRef,
	finding,
	guidance,
	scans,
	verifyResult,
	busy,
	error,
	onClose,
	onRefresh,
	onStatusChange,
	onAddRemediation,
	onVerifyFix,
}: {
	drawerRef: RefObject<HTMLElement | null>;
	finding: FindingDetail;
	guidance: GuidanceResponse | null;
	scans: ScanRow[];
	verifyResult: FixVerifyResponse | null;
	busy: boolean;
	error: ApiError | null;
	onRefresh: () => void;
	onClose: () => void;
	onStatusChange: (
		status: string,
		rationale: string,
		scanId: string,
	) => Promise<boolean>;
	onAddRemediation: (
		description: string,
		proposedChange: string,
	) => Promise<boolean>;
	onVerifyFix: (
		scanId: string,
		remediationId: string,
		resolveIfVerified: boolean,
		note: string,
	) => void;
}) {
	const [nextStatus, setNextStatus] = useState(finding.status);
	const [rationale, setRationale] = useState("");
	const [verifyScanId, setVerifyScanId] = useState(scans[0]?.id || "");
	const [remDesc, setRemDesc] = useState("");
	const [remChange, setRemChange] = useState("");
	const [selectedRemId, setSelectedRemId] = useState(
		finding.remediations[0]?.id || "",
	);
	const [resolveOnVerify, setResolveOnVerify] = useState(false);

	const delay = useRetryDelay(error);
	const blocked = busy || delay > 0 || error?.uncertain;
	async function submitStatus(e: FormEvent) {
		e.preventDefault();
		if (blocked || !rationale.trim()) return;
		if (await onStatusChange(nextStatus, rationale.trim(), verifyScanId))
			setRationale("");
	}

	async function submitRemediation(e: FormEvent) {
		e.preventDefault();
		if (blocked || !remDesc.trim()) return;
		if (!(await onAddRemediation(remDesc.trim(), remChange.trim()))) return;
		setRemDesc("");
		setRemChange("");
	}

	function submitVerify(e: FormEvent) {
		e.preventDefault();
		if (blocked || !verifyScanId) return;
		onVerifyFix(
			verifyScanId,
			selectedRemId,
			resolveOnVerify,
			"Scoped offline retest from dashboard.",
		);
	}

	return (
		<section
			ref={drawerRef}
			tabIndex={-1}
			onKeyDown={(e) => {
				if (e.key === "Escape" && !busy) onClose();
			}}
			aria-label={`Finding details for ${finding.category}`}
			className="scroll-mt-5 focus:outline-2 focus:outline-blue-600 space-y-5 rounded-xl border border-slate-200 bg-white p-5 shadow-sm"
		>
			<div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
				<div>
					<div className="flex flex-wrap items-center gap-2">
						<Badge value={finding.priority || "NO_PRIORITY"} />
						<Badge value={finding.severity || "UNREPORTED"} />
						<Badge value={finding.status} />
						{finding.cwe ? <Badge value={finding.cwe} /> : null}
					</div>
					<h3 className="mt-2 text-lg font-semibold">{finding.category}</h3>
					<p className="font-mono text-xs text-slate-600">
						{finding.detection_source} · Fingerprint{" "}
						{shortSha(finding.fingerprint)} · First{" "}
						{shortSha(finding.first_commit_sha)} · Last{" "}
						{shortSha(finding.last_commit_sha)}
					</p>
				</div>
				<button
					type="button"
					disabled={busy}
					onClick={onClose}
					className="rounded-md border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
				>
					Close
				</button>
			</div>

			{error ? (
				<StateBanner
					state="error"
					title={
						error.uncertain ? "Change unconfirmed" : "Finding request failed"
					}
					detail={error.message}
					action={
						!busy && (
							<RetryButton
								error={error}
								label="Check finding"
								onRetry={onRefresh}
							/>
						)
					}
				/>
			) : null}

			{finding.advisory.advisory_id ? (
				<StateBanner
					state="partial"
					title={`Linked advisory: ${finding.advisory.advisory_id}`}
					detail={`Intelligence status: ${finding.advisory.intelligence_status}. Offline mode does not fetch external CVSS summaries.`}
				/>
			) : null}

			<div>
				<h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
					Occurrence timeline across commits ({finding.occurrences.length})
				</h4>
				<div className="mt-2 overflow-x-auto rounded border border-slate-200">
					<table
						aria-label="Occurrence timeline"
						className="responsive-records w-full text-left text-xs"
					>
						<thead className="border-b border-slate-200 bg-slate-50 font-mono text-[11px] uppercase text-slate-600">
							<tr>
								<th className="px-3 py-2">Commit</th>
								<th className="px-3 py-2">Path & lines</th>
								<th className="px-3 py-2">Coverage</th>
								<th className="px-3 py-2">Validation</th>
								<th className="px-3 py-2">Observed</th>
							</tr>
						</thead>
						<tbody className="divide-y divide-slate-100">
							{finding.occurrences.map((occ) => (
								<tr key={occ.id}>
									<td data-label="Commit" className="px-3 py-2 font-mono">
										{shortSha(occ.commit_sha)}
									</td>
									<td data-label="Path & lines" className="px-3 py-2 font-mono">
										{occ.path}:{occ.start_line ?? "?"}
										{occ.end_line && occ.end_line !== occ.start_line
											? `-${occ.end_line}`
											: ""}
									</td>
									<td data-label="Coverage" className="px-3 py-2">
										<Badge value={occ.scan_coverage} />
									</td>
									<td data-label="Validation" className="px-3 py-2">
										<Badge value={occ.validation} />
									</td>
									<td
										data-label="Observed"
										className="px-3 py-2 text-slate-600"
									>
										{formatTime(occ.created_at)}
									</td>
								</tr>
							))}
						</tbody>
					</table>
				</div>
			</div>

			{guidance ? (
				<div className="rounded-lg border border-blue-200 bg-blue-50/60 p-4 text-sm">
					<div className="flex flex-wrap items-center justify-between gap-2">
						<h4 className="font-semibold text-blue-950">
							Offline remediation guidance ({guidance.playbook_key})
						</h4>
						<span className="font-mono text-[11px] text-blue-800">
							No AI used
						</span>
					</div>
					<p className="mt-1 text-xs text-blue-900">{guidance.summary}</p>
					<ol className="mt-2 list-decimal space-y-1 pl-5 text-xs text-blue-950">
						{guidance.steps.map((step) => (
							<li key={step}>{step}</li>
						))}
					</ol>
					<p className="mt-2 text-xs text-blue-800">
						Verify: {guidance.verification_hint}
					</p>
				</div>
			) : null}

			<div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
				<form
					onSubmit={submitStatus}
					className="space-y-3 rounded-lg border border-slate-200 p-4"
				>
					<h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
						Update lifecycle status
					</h4>
					<select
						aria-label="New finding status"
						value={nextStatus}
						onChange={(e) =>
							setNextStatus(e.target.value as FindingDetail["status"])
						}
						className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
					>
						{[
							"OPEN",
							"UNDER_REVIEW",
							"CONFIRMED",
							"RESOLVED",
							"REOPENED",
							"FALSE_POSITIVE",
						].map((s) => (
							<option key={s} value={s}>
								{s}
							</option>
						))}
					</select>
					<input
						type="text"
						required
						readOnly={busy}
						value={rationale}
						onChange={(e) => setRationale(e.target.value)}
						placeholder="Required rationale..."
						aria-label="Status transition rationale"
						className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
					/>
					<button
						type="submit"
						disabled={blocked}
						className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
					>
						Apply status transition
					</button>
				</form>

				<form
					onSubmit={submitVerify}
					className="space-y-3 rounded-lg border border-slate-200 p-4"
				>
					<h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
						Offline fix verification retest
					</h4>
					<label
						className="block text-sm font-medium"
						htmlFor="verification-scan"
					>
						Verification scan
					</label>
					<select
						id="verification-scan"
						value={verifyScanId}
						onChange={(e) => setVerifyScanId(e.target.value)}
						className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm font-mono"
					>
						{scans.length === 0 ? (
							<option value="">No scans available</option>
						) : (
							scans.map((s) => (
								<option key={s.id} value={s.id}>
									{s.id.slice(0, 8)} · {s.scan_type} · {s.coverage}
								</option>
							))
						)}
					</select>
					{finding.remediations.length > 0 ? (
						<select
							aria-label="Remediation to verify"
							value={selectedRemId}
							onChange={(e) => setSelectedRemId(e.target.value)}
							className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-xs font-mono"
						>
							<option value="">No linked remediation</option>
							{finding.remediations.map((r) => (
								<option key={r.id} value={r.id}>
									{r.id.slice(0, 8)} · {r.verification}
								</option>
							))}
						</select>
					) : null}
					<label className="flex items-center gap-2 text-xs text-slate-700">
						<input
							type="checkbox"
							checked={resolveOnVerify}
							onChange={(e) => setResolveOnVerify(e.target.checked)}
						/>
						Resolve finding if verified fixed
					</label>
					<button
						type="submit"
						disabled={blocked || !verifyScanId}
						className="rounded-md bg-blue-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
					>
						Run scoped retest
					</button>
					{verifyResult?.vulnerability_id === finding.id &&
					verifyResult.verification_scan_id === verifyScanId &&
					verifyResult.remediation_id === (selectedRemId || null) ? (
						<div
							role="status"
							className="rounded border border-slate-200 bg-slate-50 p-2 text-xs"
						>
							Result: <Badge value={verifyResult.result} />
							{verifyResult.limitations.length > 0 ? (
								<p className="mt-1 text-slate-600">
									Limitations: {verifyResult.limitations.join(", ")}
								</p>
							) : null}
						</div>
					) : null}
				</form>
			</div>

			<form
				onSubmit={submitRemediation}
				className="space-y-2 rounded-lg border border-slate-200 p-4"
			>
				<h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
					Record remediation ({finding.remediations.length} tracked)
				</h4>
				<input
					type="text"
					required
					readOnly={busy}
					value={remDesc}
					onChange={(e) => setRemDesc(e.target.value)}
					placeholder="Describe the remediation plan..."
					aria-label="Remediation description"
					className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-sm"
				/>
				<textarea
					rows={2}
					readOnly={busy}
					value={remChange}
					onChange={(e) => setRemChange(e.target.value)}
					placeholder="Optional proposed code change (advisory only, never auto-applied)..."
					aria-label="Proposed code change"
					className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono text-xs"
				/>
				<button
					type="submit"
					disabled={blocked}
					className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
				>
					Save remediation
				</button>
				{finding.remediations.length > 0 ? (
					<ul className="mt-2 divide-y divide-slate-100 text-xs">
						{finding.remediations.map((r) => (
							<li key={r.id} className="flex items-center justify-between py-2">
								<span>
									<strong>{r.source}</strong> · {r.description}
								</span>
								<Badge value={r.verification} />
							</li>
						))}
					</ul>
				) : null}
			</form>

			{finding.red_team_reviews.length > 0 ? (
				<div>
					<h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
						Linked Red Team reviews ({finding.red_team_reviews.length})
					</h4>
					<ul className="mt-2 space-y-1.5 text-xs">
						{finding.red_team_reviews.map((rt) => (
							<li
								key={rt.id}
								className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-100 bg-slate-50 px-3 py-2"
							>
								<span className="font-mono">
									{rt.action} · {rt.proof_strength || "untraced"}
								</span>
								<div className="flex items-center gap-2">
									<Badge value={rt.status} />
									{rt.verdict ? <Badge value={rt.verdict} /> : null}
								</div>
							</li>
						))}
					</ul>
				</div>
			) : null}
		</section>
	);
}
