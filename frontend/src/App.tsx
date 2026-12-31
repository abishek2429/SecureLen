import {
	type FormEvent,
	useCallback,
	useEffect,
	useRef,
	useState,
} from "react";
import {
	ApiError,
	api,
	type CommitRow,
	type DependencyGraphData,
	type DynamicAssessment,
	type FindingDetail,
	type FindingSummary,
	type FixVerifyResponse,
	type GitHubStatus,
	type GuidanceResponse,
	isSafeGitHubRedirect,
	type Profile,
	type Project,
	type RedTeamReview,
	type RepositoryLink,
	type RepositoryReport,
	refreshSession,
	repositoryLabel,
	type ScanRow,
	type SyncStatus,
} from "./api";
import { ConnectRepository } from "./components/ConnectRepository";
import { DependencyGraph } from "./components/DependencyGraph";
import { FindingDrawer } from "./components/FindingDrawer";
import { ReportPanel } from "./components/ReportPanel";
import {
	Badge,
	formatTime,
	ShieldMark,
	StateBanner,
	shortSha,
} from "./components/StatusViews";

type Tab =
	| "overview"
	| "findings"
	| "dependencies"
	| "commits"
	| "red-team"
	| "report"
	| "settings";

const TABS: Array<{ id: Tab; label: string }> = [
	{ id: "overview", label: "Overview" },
	{ id: "findings", label: "Findings" },
	{ id: "dependencies", label: "Dependencies" },
	{ id: "commits", label: "Commits & Scans" },
	{ id: "red-team", label: "Red Team" },
	{ id: "report", label: "Report" },
	{ id: "settings", label: "Settings" },
];

export default function App() {
	const [booting, setBooting] = useState(true);
	const [user, setUser] = useState<Profile | null>(null);
	const [authMode, setAuthMode] = useState<"login" | "register">("login");
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [displayName, setDisplayName] = useState("");
	const [authError, setAuthError] = useState<string | null>(null);
	const [notice, setNotice] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);

	const [tab, setTab] = useState<Tab>("overview");
	const [projects, setProjects] = useState<Project[]>([]);
	const [selectedProjectId, setSelectedProjectId] = useState<string>("");
	const [newProjectName, setNewProjectName] = useState("");
	const [githubStatus, setGithubStatus] = useState<GitHubStatus | null>(null);
	const [repos, setRepos] = useState<RepositoryLink[]>([]);
	const [selectedRepoId, setSelectedRepoId] = useState<string>("");

	const [loadingRepo, setLoadingRepo] = useState(false);
	const [repoError, setRepoError] = useState<string | null>(null);
	const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null);
	const [scans, setScans] = useState<ScanRow[]>([]);
	const [commits, setCommits] = useState<CommitRow[]>([]);
	const [findings, setFindings] = useState<FindingSummary[]>([]);
	const [redReviews, setRedReviews] = useState<RedTeamReview[]>([]);
	const [dynamicRows, setDynamicRows] = useState<DynamicAssessment[]>([]);
	const [report, setReport] = useState<RepositoryReport | null>(null);
	const [deps, setDeps] = useState<DependencyGraphData | null>(null);

	const [activeFinding, setActiveFinding] = useState<FindingDetail | null>(
		null,
	);
	const [guidance, setGuidance] = useState<GuidanceResponse | null>(null);
	const [verifyResult, setVerifyResult] = useState<FixVerifyResponse | null>(
		null,
	);
	const [drawerError, setDrawerError] = useState<string | null>(null);
	const [profileName, setProfileName] = useState("");

	const currentRepo = useRef("");
	const requestNumber = useRef(0);
	const [branchName, setBranchName] = useState("");
	const project = projects.find((p) => p.id === selectedProjectId);
	const monitored =
		report?.branches.filter((b) => b.monitoring && !b.missing) ?? [];
	const branch =
		monitored.find((b) => b.name === branchName) ??
		monitored.find((b) => b.name === report?.repository.default_branch) ??
		monitored[0];
	const ready = syncStatus?.branches.find(
		(b) => b.branch === branch?.name,
	)?.ready_for_assessment;

	const loadRepoData = useCallback(async (repoId: string) => {
		if (!repoId || repoId !== currentRepo.current) return;
		const seq = ++requestNumber.current;
		setLoadingRepo(true);
		setRepoError(null);
		try {
			const [sStatus, sList, cList, fPage, rPage, dPage, rep] =
				await Promise.all([
					api.syncStatus(repoId),
					api.scans(repoId),
					api.commits(repoId),
					api.findings(repoId),
					api.redTeamReviews(repoId),
					api.dynamicAssessments(repoId),
					api.reportSummary(repoId),
				]);
			if (seq !== requestNumber.current) return;
			setSyncStatus(sStatus);
			setScans(sList);
			setCommits(cList);
			setFindings(fPage.items);
			setRedReviews(rPage.items);
			setDynamicRows(dPage.items);
			setReport(rep);
		} catch (err) {
			if (seq !== requestNumber.current) return;
			setRepoError(
				err instanceof ApiError
					? err.message
					: "Failed to load repository data",
			);
		} finally {
			if (seq === requestNumber.current) setLoadingRepo(false);
		}
	}, []);

	useEffect(() => {
		let cancelled = false;
		(async () => {
			try {
				const renewed = await refreshSession();
				if (renewed && !cancelled) {
					const me = await api.me();
					if (!cancelled) {
						setUser(me);
						setProfileName(me.display_name);
					}
				}
			} catch {
				// Stay unauthenticated when backend or session is unavailable.
			} finally {
				if (!cancelled) setBooting(false);
			}
		})();
		return () => {
			cancelled = true;
		};
	}, []);

	const userId = user?.id;
	useEffect(() => {
		if (!userId) return;
		let active = true;
		api
			.projects()
			.then((page) => {
				if (!active) return;
				setProjects(page.items);
				setSelectedProjectId(page.items[0]?.id ?? "");
			})
			.catch(() => {
				if (active) setRepoError("Could not load projects.");
			});
		api
			.githubStatus()
			.then((status) => {
				if (active) setGithubStatus(status);
			})
			.catch(() => {
				if (active) setGithubStatus(null);
			});
		return () => {
			active = false;
		};
	}, [userId]);

	const [listing, setListing] = useState(false);
	useEffect(() => {
		let active = true;
		setRepos([]);
		setBranchName("");
		setSelectedRepoId("");
		setRepoError(null);
		if (!selectedProjectId) return;
		setListing(true);
		api
			.repositories(selectedProjectId)
			.then((data) => {
				if (!active) return;
				setRepos(data.items);
				setSelectedRepoId(data.items[0]?.id ?? "");
			})
			.catch(() => {
				if (active) setRepoError("Could not load connected repositories.");
			})
			.finally(() => {
				if (active) setListing(false);
			});
		return () => {
			active = false;
		};
	}, [selectedProjectId]);

	useEffect(() => {
		currentRepo.current = selectedRepoId;
		setActiveFinding(null);
		setGuidance(null);
		setVerifyResult(null);
		setSyncStatus(null);
		setReport(null);
		setScans([]);
		setCommits([]);
		setFindings([]);
		setDynamicRows([]);
		setRedReviews([]);
		setLoadingRepo(false);
		if (selectedRepoId) void loadRepoData(selectedRepoId);
		return () => {
			requestNumber.current++;
			currentRepo.current = "";
		};
	}, [selectedRepoId, loadRepoData]);

	const branchId = branch?.id;
	const graphRevision = branch?.synchronized_sha;
	useEffect(() => {
		setDeps(null);
		if (!branchId || !graphRevision || !selectedRepoId) return;
		let active = true;
		api
			.dependencies(selectedRepoId, branchId)
			.then((result) => {
				if (active) setDeps(result);
			})
			.catch(() => {
				if (active) setRepoError("Could not load the dependency graph.");
			});
		return () => {
			active = false;
		};
	}, [branchId, graphRevision, selectedRepoId]);

	function connected(repo: RepositoryLink, name: string) {
		if (repo.project_id !== selectedProjectId) return;
		setRepos((previous) => [
			repo,
			...previous.filter((item) => item.id !== repo.id),
		]);
		setSelectedRepoId(repo.id);
		setBranchName(name);

		setTab("overview");
		if (repo.id === selectedRepoId) void loadRepoData(repo.id);
	}

	async function requestWork(operation: "sync" | "review") {
		if (!branch || !selectedRepoId || busy) return;
		setBusy(true);
		try {
			if (operation === "sync")
				await api.requestSync(selectedRepoId, branch.name);
			else await api.requestScan(selectedRepoId, branch.name);
			await loadRepoData(selectedRepoId);
		} catch (err) {
			if (currentRepo.current === selectedRepoId)
				setRepoError(err instanceof ApiError ? err.message : "Request failed.");
		} finally {
			setBusy(false);
		}
	}

	async function handleAuth(e: FormEvent) {
		e.preventDefault();
		setAuthError(null);
		setNotice(null);
		setBusy(true);
		try {
			if (authMode === "register") {
				await api.register(email.trim(), password, displayName.trim());
				setNotice("Account created. Sign in to continue.");
				setAuthMode("login");
			} else {
				await api.login(email.trim(), password);
				const me = await api.me();
				setUser(me);
				setProfileName(me.display_name);
				setPassword("");
			}
		} catch (err) {
			setAuthError(
				err instanceof ApiError ? err.message : "Authentication failed",
			);
		} finally {
			setBusy(false);
		}
	}

	async function handleLogout() {
		await api.logout();
		setUser(null);
		setGithubStatus(null);
		setTab("overview");
		setListing(false);
		setNotice(null);
		setProjects([]);
		setRepos([]);
		setSelectedProjectId("");
		setSelectedRepoId("");
		setActiveFinding(null);
	}

	async function handleCreateProject(e: FormEvent) {
		e.preventDefault();
		if (!newProjectName.trim()) return;
		setBusy(true);
		setRepoError(null);
		try {
			const created = await api.createProject(newProjectName.trim());
			setProjects((prev) => [created, ...prev]);
			setSelectedProjectId(created.id);
			setNewProjectName("");
		} catch (err) {
			setRepoError(
				err instanceof ApiError ? err.message : "Could not create project",
			);
		} finally {
			setBusy(false);
		}
	}

	async function openFinding(
		vulnId: string,
		result: FixVerifyResponse | null = null,
	) {
		setDrawerError(null);
		setVerifyResult(result);
		try {
			const [detail, guide] = await Promise.all([
				api.findingDetail(vulnId),
				api.guidance(vulnId),
			]);
			setActiveFinding(detail);
			setGuidance(guide);
		} catch (err) {
			setDrawerError(
				err instanceof ApiError
					? err.message
					: "Could not load finding details",
			);
		}
	}

	async function handleDefectDojoExport(branchId: string, tool: string) {
		if (!selectedRepoId) return;
		try {
			const payload = await api.defectDojoExport(
				selectedRepoId,
				branchId,
				tool,
			);
			const blob = new Blob([JSON.stringify(payload, null, 2)], {
				type: "application/json",
			});
			const url = URL.createObjectURL(blob);
			const a = document.createElement("a");
			a.href = url;
			a.download = `securelen-defectdojo-${tool}.json`;
			a.click();
			URL.revokeObjectURL(url);
		} catch (err) {
			setRepoError(err instanceof ApiError ? err.message : "Export failed");
		}
	}

	if (!user) {
		return (
			<div className="mx-auto flex min-h-svh max-w-7xl flex-col px-[6vw]">
				<header className="flex items-center justify-between border-b border-blue-950/15 py-6">
					<div className="flex items-center gap-2 text-xl font-bold tracking-tight">
						<ShieldMark size={28} />
						SecureLen
					</div>
					<span className="font-mono text-xs tracking-widest text-slate-600">
						ASSESSMENT CONSOLE
					</span>
				</header>
				<main className="grid flex-1 items-center gap-10 py-10 md:grid-cols-2">
					<section>
						<p className="mb-5 flex items-center gap-3 font-mono text-xs font-semibold uppercase tracking-widest text-blue-700">
							<span className="h-px w-9 bg-current" />
							Change-aware security assessment
						</p>
						<h1 className="text-[clamp(2.8rem,6vw,5.2rem)] leading-none font-semibold tracking-[-0.06em]">
							Secure<span className="text-blue-600">Len</span>
						</h1>
						<p className="mt-6 max-w-md text-base leading-relaxed text-slate-600">
							Track repository revisions, dependency-aware reviews, Red and Blue
							team evidence, offline remediation guidance and scoped fix
							verification. All metrics come strictly from live backend records.
						</p>
					</section>
					<section className="mx-auto w-full max-w-md rounded-xl border border-slate-200 bg-white p-6 shadow-sm">
						<div className="flex gap-2 border-b border-slate-200 pb-3">
							<button
								type="button"
								onClick={() => setAuthMode("login")}
								className={`rounded px-3 py-1 text-sm font-medium ${authMode === "login" ? "bg-blue-600 text-white" : "text-slate-600 hover:bg-slate-100"}`}
							>
								Sign in
							</button>
							<button
								type="button"
								onClick={() => setAuthMode("register")}
								className={`rounded px-3 py-1 text-sm font-medium ${authMode === "register" ? "bg-blue-600 text-white" : "text-slate-600 hover:bg-slate-100"}`}
							>
								Create account
							</button>
						</div>
						{booting ? (
							<div className="mt-4">
								<StateBanner
									state="loading"
									title="Checking existing session"
								/>
							</div>
						) : null}
						{authError ? (
							<div className="mt-4">
								<StateBanner
									state="error"
									title="Authentication error"
									detail={authError}
								/>
							</div>
						) : null}
						{notice ? (
							<div className="mt-4">
								<StateBanner state="empty" title={notice} />
							</div>
						) : null}
						<form onSubmit={handleAuth} className="mt-4 space-y-3">
							{authMode === "register" ? (
								<div>
									<label
										htmlFor="auth-name"
										className="block text-xs font-medium text-slate-700"
									>
										Display name
									</label>
									<input
										id="auth-name"
										type="text"
										required
										value={displayName}
										onChange={(e) => setDisplayName(e.target.value)}
										className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
									/>
								</div>
							) : null}
							<div>
								<label
									htmlFor="auth-email"
									className="block text-xs font-medium text-slate-700"
								>
									Email
								</label>
								<input
									id="auth-email"
									type="email"
									required
									value={email}
									onChange={(e) => setEmail(e.target.value)}
									className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
								/>
							</div>
							<div>
								<label
									htmlFor="auth-password"
									className="block text-xs font-medium text-slate-700"
								>
									Password (12+ characters)
								</label>
								<input
									id="auth-password"
									type="password"
									required
									minLength={12}
									value={password}
									onChange={(e) => setPassword(e.target.value)}
									className="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
								/>
							</div>
							<button
								type="submit"
								disabled={busy}
								className="w-full rounded-md bg-blue-600 px-4 py-2 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
							>
								{authMode === "login" ? "Sign in" : "Create account"}
							</button>
						</form>
					</section>
				</main>
				<footer className="flex flex-wrap justify-between gap-2 border-t border-blue-950/15 py-5 font-mono text-xs text-slate-600">
					<span>Live backend data only · No demonstration statistics</span>
					<span>Dynamic execution deferred</span>
				</footer>
			</div>
		);
	}

	const staleBranch = report?.branches.some((b) => b.stale) ?? false;

	return (
		<div className="min-h-svh bg-[#f6f9ff] text-[#102047]">
			<header className="border-b border-slate-200 bg-white">
				<div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
					<div className="flex items-center gap-2 text-lg font-bold tracking-tight">
						<ShieldMark size={24} />
						SecureLen
					</div>
					<div className="flex flex-wrap items-center gap-3 text-xs">
						<select
							aria-label="Active project"
							value={selectedProjectId}
							onChange={(e) => setSelectedProjectId(e.target.value)}
							className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
						>
							{projects.length === 0 ? (
								<option value="">No projects</option>
							) : (
								projects.map((p) => (
									<option key={p.id} value={p.id}>
										{p.name}
									</option>
								))
							)}
						</select>
						<select
							aria-label="Active repository"
							value={selectedRepoId}
							onChange={(e) => {
								setBranchName("");
								setSelectedRepoId(e.target.value);
							}}
							className="rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs"
						>
							{repos.length === 0 ? (
								<option value="">No repositories</option>
							) : (
								repos.map((r) => (
									<option key={r.id} value={r.id}>
										{repositoryLabel(r)}
									</option>
								))
							)}
						</select>
						<span className="text-slate-600">{user.display_name}</span>
						<button
							type="button"
							onClick={handleLogout}
							className="rounded border border-slate-300 px-2.5 py-1 hover:bg-slate-50"
						>
							Sign out
						</button>
					</div>
				</div>
				<nav
					aria-label="Workspace navigation"
					className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-6"
				>
					{TABS.map((item) => (
						<button
							key={item.id}
							type="button"
							onClick={() => setTab(item.id)}
							aria-current={tab === item.id ? "page" : undefined}
							className={`border-b-2 px-3 py-2.5 text-sm font-medium whitespace-nowrap ${tab === item.id ? "border-blue-600 text-blue-700" : "border-transparent text-slate-600 hover:text-slate-900"}`}
						>
							{item.label}
						</button>
					))}
				</nav>
			</header>

			<main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
				{repoError ? (
					<StateBanner
						state="error"
						title="Backend request failed"
						detail={repoError}
					/>
				) : null}
				{loadingRepo ? (
					<StateBanner state="loading" title="Loading live repository data" />
				) : null}
				{staleBranch ? (
					<StateBanner
						state="stale"
						title="Observed head differs from synchronized revision"
						detail="Run synchronization to inspect the latest GitHub commit before trusting branch coverage."
					/>
				) : null}

				{tab === "overview" ? (
					<div className="space-y-6">
						{projects.length === 0 ? (
							<StateBanner
								state="empty"
								title="Create your first project"
								detail="Projects isolate repositories, scans, findings and reports."
							/>
						) : listing ? (
							<StateBanner state="loading" title="Loading repositories" />
						) : !selectedRepoId ? (
							<StateBanner
								state="empty"
								title="No repositories connected to this project"
								detail={
									githubStatus?.available
										? "Open Settings to link GitHub and connect a repository."
										: "GitHub App integration is currently unavailable on this server."
								}
							/>
						) : null}

						{project && githubStatus?.available && (
							<button
								type="button"
								className="text-sm font-semibold text-blue-700"
								onClick={() => setTab("settings")}
							>
								{githubStatus.linked
									? "Connect a GitHub repository"
									: "Link your GitHub account"}{" "}
								→
							</button>
						)}
						<form
							onSubmit={handleCreateProject}
							className="flex flex-wrap gap-2 rounded-lg border border-slate-200 bg-white p-4"
						>
							<input
								type="text"
								required
								value={newProjectName}
								onChange={(e) => setNewProjectName(e.target.value)}
								placeholder="New project name..."
								aria-label="New project name"
								className="flex-1 rounded border border-slate-300 px-3 py-1.5 text-sm"
							/>
							<button
								type="submit"
								disabled={busy}
								className="rounded-md bg-blue-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-blue-700"
							>
								Create project
							</button>
						</form>

						{selectedRepoId && syncStatus ? (
							<div className="space-y-4">
								<div className="flex flex-wrap items-center gap-2">
									{branch && (
										<select
											aria-label="Monitored branch"
											className="rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
											value={branch.name}
											onChange={(e) => setBranchName(e.target.value)}
										>
											{monitored.map((item) => (
												<option key={item.id} value={item.name}>
													{item.name}
												</option>
											))}
										</select>
									)}
									<button
										type="button"
										disabled={busy || !branch}
										onClick={() => requestWork("sync")}
										className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium hover:bg-slate-50 disabled:opacity-50"
									>
										Synchronize branch
									</button>
									<button
										type="button"
										disabled={busy || !ready}
										onClick={() => requestWork("review")}
										className="rounded-md bg-blue-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-blue-700 disabled:opacity-50"
									>
										Request full review
									</button>
									<button
										type="button"
										className="px-3 py-1.5 text-sm text-blue-700"
										disabled={loadingRepo}
										onClick={() => loadRepoData(selectedRepoId)}
									>
										Refresh status
									</button>
								</div>
								<p role="status" className="text-sm text-slate-600">
									Latest synchronization ·{" "}
									{syncStatus.latest?.status ?? "No jobs recorded"}
									{syncStatus.latest?.failure_code &&
										` · ${syncStatus.latest.failure_code}`}
								</p>
								<div className="grid gap-4 md:grid-cols-3">
									<div className="rounded-lg border border-slate-200 bg-white p-4">
										<p className="text-xs text-slate-500">Findings tracked</p>
										<p className="mt-1 font-mono text-2xl font-semibold">
											{report?.findings.total ?? 0}
										</p>
									</div>
									<div className="rounded-lg border border-slate-200 bg-white p-4">
										<p className="text-xs text-slate-500">Scans recorded</p>
										<p className="mt-1 font-mono text-2xl font-semibold">
											{scans.length}
										</p>
									</div>
									<div className="rounded-lg border border-slate-200 bg-white p-4">
										<p className="text-xs text-slate-500">Dynamic imports</p>
										<p className="mt-1 font-mono text-2xl font-semibold">
											{dynamicRows.length}
										</p>
									</div>
								</div>
							</div>
						) : null}
					</div>
				) : null}

				{tab === "findings" ? (
					<div className="space-y-4">
						{findings.length === 0 ? (
							<StateBanner
								state="empty"
								title="No findings recorded"
								detail="Empty lists do not certify security coverage; verify scan coverage in Commits & Scans."
							/>
						) : (
							<div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
								<table className="w-full text-left text-xs">
									<thead className="border-b border-slate-200 bg-slate-50 font-mono text-[11px] uppercase text-slate-600">
										<tr>
											<th className="px-3 py-2">Priority</th>
											<th className="px-3 py-2">Severity</th>
											<th className="px-3 py-2">Category</th>
											<th className="px-3 py-2">Scanner</th>
											<th className="px-3 py-2">Status</th>
											<th className="px-3 py-2">Occurrences</th>
											<th className="px-3 py-2" />
										</tr>
									</thead>
									<tbody className="divide-y divide-slate-100">
										{findings.map((f) => (
											<tr key={f.id}>
												<td className="px-3 py-2">
													<Badge value={f.priority || "NONE"} />
												</td>
												<td className="px-3 py-2">
													<Badge value={f.severity || "UNREPORTED"} />
												</td>
												<td className="px-3 py-2 font-medium">{f.category}</td>
												<td className="px-3 py-2 font-mono">
													{f.detection_source}
												</td>
												<td className="px-3 py-2">
													<Badge value={f.status} />
												</td>
												<td className="px-3 py-2 font-mono">
													{f.occurrence_count}
												</td>
												<td className="px-3 py-2 text-right">
													<button
														type="button"
														onClick={() => openFinding(f.id)}
														className="rounded border border-blue-200 bg-blue-50 px-2.5 py-1 text-xs font-medium text-blue-700 hover:bg-blue-100"
													>
														Inspect
													</button>
												</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						)}
						{activeFinding ? (
							<FindingDrawer
								key={activeFinding.id}
								finding={activeFinding}
								guidance={guidance}
								scans={scans}
								verifyResult={verifyResult}
								busy={busy}
								error={drawerError}
								onClose={() => setActiveFinding(null)}
								onStatusChange={async (status, rationale, scanId) => {
									setBusy(true);
									setDrawerError(null);
									try {
										const updated = await api.updateFindingStatus(
											activeFinding.id,
											{
												status,
												rationale,
												verification_scan_id:
													status === "RESOLVED" ? scanId || null : null,
											},
										);
										setActiveFinding(updated);
										await loadRepoData(selectedRepoId);
									} catch (err) {
										setDrawerError(
											err instanceof ApiError
												? err.message
												: "Status update failed",
										);
									} finally {
										setBusy(false);
									}
								}}
								onAddRemediation={async (description, proposedChange) => {
									setBusy(true);
									setDrawerError(null);
									try {
										await api.addRemediation(activeFinding.id, {
											description,
											source: "MANUAL",
											proposed_change: proposedChange || null,
											occurrence_id: activeFinding.occurrences[0]?.id || null,
											priority: activeFinding.priority,
										});
										await openFinding(activeFinding.id);
									} catch (err) {
										setDrawerError(
											err instanceof ApiError
												? err.message
												: "Could not save remediation",
										);
									} finally {
										setBusy(false);
									}
								}}
								onVerifyFix={async (scanId, remId, resolve, note) => {
									setBusy(true);
									setDrawerError(null);
									try {
										setVerifyResult(null);
										const res = await api.verifyFix(activeFinding.id, {
											verification_scan_id: scanId,
											remediation_id: remId || null,
											resolve_if_verified: resolve,
											note,
										});
										await openFinding(activeFinding.id, res);
										await loadRepoData(selectedRepoId);
									} catch (err) {
										setDrawerError(
											err instanceof ApiError
												? err.message
												: "Retest verification failed",
										);
									} finally {
										setBusy(false);
									}
								}}
							/>
						) : null}
					</div>
				) : null}

				{tab === "dependencies" ? <DependencyGraph data={deps} /> : null}

				{tab === "commits" ? (
					<div className="grid gap-6 md:grid-cols-2">
						<div className="rounded-lg border border-slate-200 bg-white p-4">
							<h2 className="text-sm font-semibold">Assessment scans</h2>
							{scans.length === 0 ? (
								<div className="mt-3">
									<StateBanner state="empty" title="No scans recorded" />
								</div>
							) : (
								<ul className="mt-3 divide-y divide-slate-100 text-xs">
									{scans.map((s) => (
										<li
											key={s.id}
											className="flex flex-wrap items-center justify-between gap-2 py-2.5"
										>
											<div>
												<span className="font-mono font-semibold">
													{s.scan_type}
												</span>{" "}
												· {s.trigger} · {formatTime(s.created_at)}
											</div>
											<div className="flex gap-1.5">
												<Badge value={s.status} />
												<Badge value={s.coverage} />
											</div>
										</li>
									))}
								</ul>
							)}
						</div>
						<div className="rounded-lg border border-slate-200 bg-white p-4">
							<h2 className="text-sm font-semibold">Commit timeline</h2>
							{commits.length === 0 ? (
								<div className="mt-3">
									<StateBanner state="empty" title="No synchronized commits" />
								</div>
							) : (
								<ul className="mt-3 divide-y divide-slate-100 text-xs">
									{commits.map((c) => (
										<li key={c.id} className="flex justify-between py-2">
											<code className="font-mono">{shortSha(c.sha)}</code>
											<span className="text-slate-600">
												{formatTime(c.committed_at)}
											</span>
										</li>
									))}
								</ul>
							)}
						</div>
					</div>
				) : null}

				{tab === "red-team" ? (
					<div className="space-y-4">
						{redReviews.length === 0 ? (
							<StateBanner
								state="empty"
								title="No Red Team reviews recorded"
								detail="Red Team reviews are approval-gated static evidence and import-graph traces."
							/>
						) : (
							<div className="space-y-3">
								{redReviews.map((rt) => (
									<div
										key={rt.id}
										className="rounded-lg border border-slate-200 bg-white p-4 text-xs"
									>
										<div className="flex flex-wrap items-center justify-between gap-2">
											<div className="font-mono font-semibold">
												{rt.action} · {rt.proof_strength || "untraced"}
											</div>
											<div className="flex gap-1.5">
												<Badge value={rt.status} />
												{rt.verdict ? <Badge value={rt.verdict} /> : null}
											</div>
										</div>
										{rt.entry_points && rt.entry_points.length > 0 ? (
											<p className="mt-2 font-mono text-slate-600">
												Candidate entry points:{" "}
												{rt.entry_points.map((ep) => ep.path).join(", ")}
											</p>
										) : null}
										{rt.status === "PENDING_APPROVAL" ? (
											<div className="mt-3 flex gap-2">
												<button
													type="button"
													onClick={() =>
														api
															.approveRedTeam(rt.id, rt.policy_digest)
															.then(() => loadRepoData(selectedRepoId))
													}
													className="rounded bg-blue-600 px-2.5 py-1 text-white"
												>
													Approve
												</button>
												<button
													type="button"
													onClick={() =>
														api
															.denyRedTeam(rt.id, "Denied from console")
															.then(() => loadRepoData(selectedRepoId))
													}
													className="rounded border border-slate-300 px-2.5 py-1"
												>
													Deny
												</button>
											</div>
										) : null}
									</div>
								))}
							</div>
						)}
					</div>
				) : null}

				{tab === "report" ? (
					<ReportPanel
						report={report}
						onDefectDojoExport={handleDefectDojoExport}
					/>
				) : null}

				{tab === "settings" ? (
					<div className="grid gap-6 md:grid-cols-2">
						<form
							onSubmit={async (e) => {
								e.preventDefault();
								setBusy(true);
								try {
									const updated = await api.updateProfile(profileName.trim());
									setUser(updated);
									setNotice("Profile updated.");
								} finally {
									setBusy(false);
								}
							}}
							className="space-y-3 rounded-lg border border-slate-200 bg-white p-5"
						>
							<h2 className="text-sm font-semibold">Profile settings</h2>
							<input
								type="text"
								required
								value={profileName}
								onChange={(e) => setProfileName(e.target.value)}
								aria-label="Display name"
								className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
							/>
							<p className="text-xs text-slate-600">{user.email}</p>
							<button
								type="submit"
								disabled={busy}
								className="rounded-md bg-blue-600 px-3 py-1.5 text-sm font-medium text-white"
							>
								Save profile
							</button>
						</form>
						<div className="space-y-3 rounded-lg border border-slate-200 bg-white p-5">
							<h2 className="text-sm font-semibold">GitHub App integration</h2>
							{githubStatus === null ? (
								<StateBanner
									state="unavailable"
									title="Integration status unavailable"
								/>
							) : !githubStatus.available ? (
								<StateBanner
									state="unavailable"
									title="GitHub App not configured on this server"
								/>
							) : (
								<div className="space-y-3">
									<Badge
										value={githubStatus.linked ? "CONNECTED" : "NOT_LINKED"}
									/>
									<div className="flex flex-wrap gap-2">
										<button
											type="button"
											onClick={() =>
												api
													.githubAuthorize()
													.then(({ url }) => {
														if (isSafeGitHubRedirect(url)) {
															window.location.assign(url);
														} else {
															setRepoError(
																"Refused unexpected GitHub redirect origin.",
															);
														}
													})
													.catch((err) =>
														setRepoError(
															err instanceof ApiError
																? err.message
																: "GitHub authorization failed",
														),
													)
											}
											className="rounded-md bg-slate-900 px-3 py-1.5 text-xs font-medium text-white"
										>
											{githubStatus.linked
												? "Reauthorize GitHub"
												: "Connect GitHub"}
										</button>
										{githubStatus.linked ? (
											<button
												type="button"
												onClick={() =>
													api
														.githubInstall()
														.then(({ url }) => {
															if (isSafeGitHubRedirect(url)) {
																window.location.assign(url);
															} else {
																setRepoError(
																	"Refused unexpected GitHub redirect origin.",
																);
															}
														})
														.catch((err) =>
															setRepoError(
																err instanceof ApiError
																	? err.message
																	: "GitHub installation redirect failed",
															),
														)
												}
												className="rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium"
											>
												Install App on repositories
											</button>
										) : null}
									</div>
									{githubStatus.linked &&
										(project && !listing ? (
											<ConnectRepository
												key={project.id}
												project={project}
												onConnected={connected}
											/>
										) : (
											<p className="text-sm">
												{listing
													? "Loading repositories…"
													: "Create a project in Overview to connect a repository."}
											</p>
										))}
								</div>
							)}
						</div>
					</div>
				) : null}
			</main>
		</div>
	);
}
