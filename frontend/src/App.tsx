import {
	type FormEvent,
	useCallback,
	useEffect,
	useRef,
	useState,
	useSyncExternalStore,
} from "react";
import {
	ApiError,
	api,
	type CommitRow,
	type DependencyGraphData,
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
	type ScanRow,
	type SyncStatus,
} from "./api";
import { BranchOverview } from "./components/BranchOverview";
import { ConnectRepository } from "./components/ConnectRepository";
import { DependencyGraph } from "./components/DependencyGraph";
import { FindingDrawer } from "./components/FindingDrawer";
import { Icon } from "./components/Icon";
import { failure, RetryButton, useRetryDelay } from "./components/Recovery";
import { ReportPanel } from "./components/ReportPanel";
import { SignIn } from "./components/SignIn";
import {
	Badge,
	formatTime,
	StateBanner,
	shortSha,
} from "./components/StatusViews";
import { type Tab, Workspace } from "./components/Workspace";

import { credentials, sessionGeneration, subscribeSession } from "./session";

export default function App() {
	const generation = useSyncExternalStore(
		subscribeSession,
		sessionGeneration,
		sessionGeneration,
	);
	// Unmount the entire private workspace, including outstanding async callbacks.
	return <Dashboard key={generation} restore={generation === 0} />;
}

function Dashboard({ restore }: { restore: boolean }) {
	const [restoreError, setRestoreError] = useState<ApiError | null>(null);
	const [booting, setBooting] = useState(restore);
	const [user, setUser] = useState<Profile | null>(null);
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

	const [report, setReport] = useState<RepositoryReport | null>(null);
	const [deps, setDeps] = useState<DependencyGraphData | null>(null);

	const [activeFinding, setActiveFinding] = useState<FindingDetail | null>(
		null,
	);
	const [guidance, setGuidance] = useState<GuidanceResponse | null>(null);
	const [verifyResult, setVerifyResult] = useState<FixVerifyResponse | null>(
		null,
	);
	const [drawerError, setDrawerError] = useState<ApiError | null>(null);
	const [signOutError, setSignOutError] = useState<ApiError | null>(null);
	const [profileError, setProfileError] = useState<ApiError | null>(null);
	const [profileCheckRequired, setProfileCheckRequired] = useState(false);
	const profileDelay = useRetryDelay(profileError);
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
	const [projectError, setProjectError] = useState<ApiError | null>(null);
	const cooldown = useRetryDelay(projectError);
	const [projectsError, setProjectsError] = useState<ApiError | null>(null);
	const [repositoriesError, setRepositoriesError] = useState<ApiError | null>(
		null,
	);
	const catalogError = projectsError || repositoriesError;
	const [githubError, setGithubError] = useState<ApiError | null>(null);
	const [readError, setReadError] = useState<ApiError | null>(null);
	const [graphError, setGraphError] = useState<ApiError | null>(null);

	const [projectsLoading, setProjectsLoading] = useState(true);
	const [findingQuery, setFindingQuery] = useState("");
	const [findingLoading, setFindingLoading] = useState(false);
	const drawer = useRef<HTMLElement>(null);
	const inspectButton = useRef<HTMLButtonElement | null>(null);
	const findingRequest = useRef(0);
	const findingId = activeFinding?.id;
	useEffect(() => {
		if (findingId) drawer.current?.focus();
	}, [findingId]);
	function closeFinding() {
		findingRequest.current++;
		setActiveFinding(null);
		setFindingLoading(false);
		setDrawerError(null);
		inspectButton.current?.focus();
	}
	function navigate(next: Tab) {
		if (next !== tab) {
			setNotice(null);
			closeFinding();
			setTab(next);
		}
	}
	const loadRepoData = useCallback(async (repoId: string) => {
		if (!repoId || repoId !== currentRepo.current) return;
		const seq = ++requestNumber.current;
		setLoadingRepo(true);
		setReadError(null);
		try {
			const [sStatus, sList, cList, fPage, rPage, rep] = await Promise.all([
				api.syncStatus(repoId),
				api.scans(repoId),
				api.commits(repoId),
				api.findings(repoId),
				api.redTeamReviews(repoId),
				api.reportSummary(repoId),
			]);
			if (seq !== requestNumber.current) return;
			setSyncStatus(sStatus);
			setScans(sList);
			setCommits(cList);
			setFindings(fPage.items);
			setRedReviews(rPage.items);
			setReport(rep);
		} catch (err) {
			if (seq !== requestNumber.current) return;
			setReadError(failure(err));
		} finally {
			if (seq === requestNumber.current) setLoadingRepo(false);
		}
	}, []);

	useEffect(() => {
		if (!booting) return;
		setRestoreError(null);
		let cancelled = false;
		(async () => {
			try {
				const renewed = credentials() || (await refreshSession());
				if (renewed && !cancelled) {
					const me = await api.me();
					if (!cancelled) {
						setUser(me);
						setProfileName(me.display_name);
					}
				}
			} catch (err) {
				if (!cancelled) setRestoreError(failure(err));
			} finally {
				if (!cancelled) setBooting(false);
			}
		})();
		return () => {
			cancelled = true;
		};
	}, [booting]);

	const userId = user?.id;
	const loadProjects = useCallback(async (checkName?: string) => {
		setProjectsLoading(true);
		setProjectsError(null);
		try {
			const page = await api.projects();
			setProjects(page.items);
			if (checkName) {
				const found = page.items.find((item) => item.name === checkName);
				setNotice(
					found
						? `A project named “${checkName}” is in your project list.`
						: "Project list refreshed. Check recent projects before submitting again.",
				);
				if (found)
					setNewProjectName((current) =>
						current.trim() === checkName ? "" : current,
					);
			}
			setSelectedProjectId((previous) =>
				page.items.some((item) => item.id === previous)
					? previous
					: (page.items[0]?.id ?? ""),
			);
			setProjectError(null);
		} catch (err) {
			setProjectsError(failure(err));
		} finally {
			setProjectsLoading(false);
		}
	}, []);
	const loadGithub = useCallback(async () => {
		setGithubError(null);
		try {
			setGithubStatus(await api.githubStatus());
		} catch (err) {
			setGithubError(failure(err));
		}
	}, []);

	useEffect(() => {
		if (!userId) return;
		void loadProjects();
		void loadGithub();
	}, [userId, loadProjects, loadGithub]);

	const [listAttempt, retryList] = useState(0);
	const [listing, setListing] = useState(false);
	// biome-ignore lint/correctness/useExhaustiveDependencies: listAttempt explicitly retries this read.
	useEffect(() => {
		let active = true;
		setRepos([]);
		setBranchName("");
		setSelectedRepoId("");
		setRepoError(null);
		setRepositoriesError(null);
		if (!selectedProjectId) {
			setListing(false);
			return;
		}
		setListing(true);
		api
			.repositories(selectedProjectId)
			.then((data) => {
				if (!active) return;
				setRepos(data.items);
				setSelectedRepoId(data.items[0]?.id ?? "");
			})
			.catch((err) => {
				if (active) setRepositoriesError(failure(err));
			})
			.finally(() => {
				if (active) setListing(false);
			});
		return () => {
			active = false;
		};
	}, [selectedProjectId, listAttempt]);

	useEffect(() => {
		currentRepo.current = selectedRepoId;
		setReadError(null);
		setRepoError(null);
		findingRequest.current++;
		setFindingQuery("");
		setFindingLoading(false);
		setDrawerError(null);
		setActiveFinding(null);
		setGuidance(null);
		setVerifyResult(null);
		setSyncStatus(null);
		setReport(null);
		setScans([]);
		setCommits([]);
		setFindings([]);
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
	const [graphAttempt, retryGraph] = useState(0);
	// biome-ignore lint/correctness/useExhaustiveDependencies: graphAttempt explicitly retries this read.
	useEffect(() => {
		setGraphError(null);
		setDeps(null);
		if (!branchId || !graphRevision || !selectedRepoId) return;
		let active = true;
		api
			.dependencies(selectedRepoId, branchId)
			.then((result) => {
				if (active) setDeps(result);
			})
			.catch((err) => {
				if (active) setGraphError(failure(err));
			});
		return () => {
			active = false;
		};
	}, [branchId, graphRevision, selectedRepoId, graphAttempt]);

	function connected(repo: RepositoryLink, name: string) {
		if (repo.project_id !== selectedProjectId) return;
		setRepos((previous) => [
			repo,
			...previous.filter((item) => item.id !== repo.id),
		]);
		setSelectedRepoId(repo.id);
		setBranchName(name);

		navigate("overview");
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

	async function decide(review: RedTeamReview, approve: boolean) {
		if (busy) return;
		setBusy(true);
		setRepoError(null);
		try {
			if (approve) await api.approveRedTeam(review.id, review.policy_digest);
			else await api.denyRedTeam(review.id, "Denied from console");
			await loadRepoData(selectedRepoId);
		} catch (err) {
			if (currentRepo.current === selectedRepoId)
				setRepoError(failure(err).message);
		} finally {
			setBusy(false);
		}
	}
	async function handleLogout() {
		try {
			if (signOutError?.retryAt && signOutError.retryAt > Date.now()) return;
			setSignOutError(null);
			await api.logout();
		} catch (err) {
			setSignOutError(failure(err));
		}
	}

	async function saveProfile(e: FormEvent) {
		e.preventDefault();
		if (busy || profileDelay || profileCheckRequired) return;
		setBusy(true);
		setProfileError(null);
		setNotice(null);
		try {
			const updated = await api.updateProfile(profileName.trim());
			setUser(updated);
			setNotice("Profile updated.");
		} catch (err) {
			const error = failure(err);
			setProfileError(error);
			setProfileCheckRequired(error.uncertain);
		} finally {
			setBusy(false);
		}
	}

	async function checkSavedProfile() {
		setBusy(true);
		try {
			const saved = await api.me();
			setUser(saved);
			setProfileError(null);
			setProfileCheckRequired(false);
			setNotice(`Saved display name is “${saved.display_name}”.`);
		} catch (err) {
			setProfileError(failure(err));
		} finally {
			setBusy(false);
		}
	}

	async function handleCreateProject(e: FormEvent) {
		e.preventDefault();
		if (busy || projectError?.uncertain || cooldown) return;
		if (!newProjectName.trim()) {
			setRepoError("Enter a project name.");
			return;
		}
		setBusy(true);
		setRepoError(null);
		try {
			setNotice(null);
			setProjectError(null);
			const created = await api.createProject(newProjectName.trim());
			setProjects((prev) => [created, ...prev]);
			setSelectedProjectId(created.id);
			setNewProjectName("");
		} catch (err) {
			setProjectError(failure(err));
		} finally {
			setBusy(false);
		}
	}

	async function openFinding(
		vulnId: string,
		result: FixVerifyResponse | null = null,
	) {
		const sequence = ++findingRequest.current;
		setFindingLoading(true);
		setDrawerError(null);
		setVerifyResult(result);
		try {
			const [detail, guide] = await Promise.all([
				api.findingDetail(vulnId),
				api.guidance(vulnId),
			]);
			if (sequence !== findingRequest.current) return;
			setActiveFinding(detail);
			setGuidance(guide);
		} catch (err) {
			if (sequence !== findingRequest.current) return;
			setDrawerError(failure(err));
		} finally {
			if (sequence === findingRequest.current) setFindingLoading(false);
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

	if (!user)
		return (
			<SignIn
				booting={booting}
				restoreError={restoreError}
				checkSession={() => setBooting(true)}
				clearRestoreError={() => setRestoreError(null)}
				onLogin={(me) => {
					setUser(me);
					setProfileName(me.display_name);
				}}
			/>
		);

	const visibleFindings = findings.filter((f) =>
		[
			f.category,
			f.detection_source,
			f.status,
			f.severity ?? "UNREPORTED",
			f.priority ?? "NONE",
		].some((field) =>
			field.toLowerCase().includes(findingQuery.trim().toLowerCase()),
		),
	);
	const projectForm = (
		<form
			onSubmit={handleCreateProject}
			className="flex flex-wrap items-end gap-3"
		>
			<label className="min-w-0 flex-[1_1_220px] text-sm font-medium">
				New project name
				<input
					type="text"
					required
					readOnly={busy || projectError?.uncertain}
					value={newProjectName}
					onChange={(e) => setNewProjectName(e.target.value)}
					placeholder="Project name"
					maxLength={120}
					className="mt-2 block h-12 w-full rounded-lg border border-slate-300 px-3 font-normal"
				/>
			</label>
			<button
				type="submit"
				disabled={busy || !!projectError?.uncertain || cooldown > 0}
				className="primary"
			>
				Create project{cooldown > 0 && ` (${cooldown}s)`}
			</button>
		</form>
	);
	const waiting =
		projectsLoading ||
		listing ||
		Boolean(selectedRepoId && !report && loadingRepo);
	const section =
		tab === "settings" ||
		(!waiting && !catalogError && (!selectedRepoId || report))
			? tab
			: null;
	return (
		<Workspace
			tab={tab}
			navigate={navigate}
			projects={projects}
			projectId={selectedProjectId}
			selectProject={setSelectedProjectId}
			repos={repos}
			repoId={selectedRepoId}
			selectRepo={(id) => {
				setBranchName("");
				setSelectedRepoId(id);
			}}
			name={user.display_name}
			logout={handleLogout}
		>
			{notice && (
				<p
					role="status"
					className="rounded-lg bg-emerald-50 p-4 text-sm font-semibold text-emerald-900"
				>
					{notice}
				</p>
			)}
			{signOutError && (
				<StateBanner
					state="error"
					title="Could not confirm sign out. Retry before leaving this browser."
					action={
						<RetryButton
							error={signOutError}
							label="Retry sign out"
							onRetry={handleLogout}
						/>
					}
				/>
			)}
			{repoError ? (
				<StateBanner state="error" title="Request problem" detail={repoError} />
			) : null}

			{(waiting || loadingRepo) && (
				<StateBanner
					state="loading"
					title={
						projectsLoading
							? "Loading projects"
							: listing
								? "Loading repositories"
								: "Loading repository data"
					}
				/>
			)}
			{readError && selectedRepoId && (
				<StateBanner
					state={report ? "stale" : "error"}
					title={
						report
							? "Showing the last loaded repository data"
							: "Could not load repository data"
					}
					detail={readError.message}
					action={
						<RetryButton
							error={readError}
							label="Retry repository data"
							onRetry={() => loadRepoData(selectedRepoId)}
						/>
					}
				/>
			)}
			{catalogError ? (
				<StateBanner
					state="error"
					title={
						projectsError
							? "Could not load projects."
							: "Could not load connected repositories."
					}
					detail={catalogError.message}
					action={
						<RetryButton
							error={catalogError}
							label={projectsError ? "Retry projects" : "Retry repositories"}
							onRetry={() =>
								projectsError
									? loadProjects(
											projectError?.uncertain
												? newProjectName.trim()
												: undefined,
										)
									: retryList((n) => n + 1)
							}
						/>
					}
				/>
			) : (
				projectError &&
				!projectsLoading && (
					<StateBanner
						state="error"
						title={
							projectError.uncertain
								? "Project creation unconfirmed"
								: "Could not create project"
						}
						detail={projectError.message}
						action={
							projectError.uncertain && (
								<RetryButton
									error={projectError}
									label="Check projects"
									onRetry={() => loadProjects(newProjectName.trim())}
								/>
							)
						}
					/>
				)
			)}
			{section === "overview" &&
				(!projects.length ? (
					<section className="panel max-w-2xl space-y-5">
						<div className="grid size-12 place-items-center rounded-xl bg-blue-50 text-blue-700">
							<Icon name="folder" size={25} />
						</div>
						<div>
							<h2 className="text-xl font-semibold tracking-tight">
								Create your first project
							</h2>
							<p className="mt-2 text-sm leading-relaxed text-slate-600">
								Group repositories and their security reviews in a project. You
								can connect GitHub after creating it.
							</p>
						</div>
						{projectForm}
					</section>
				) : (
					<>
						{report && syncStatus ? (
							<BranchOverview
								report={report}
								branch={branch}
								sync={syncStatus}
								selectBranch={setBranchName}
								busy={busy || loadingRepo || !!readError}
								request={requestWork}
								refresh={() => loadRepoData(selectedRepoId)}
							/>
						) : (
							<section className="panel space-y-3">
								<h2 className="text-lg font-semibold">
									No repositories connected to this project
								</h2>
								<p className="text-sm text-slate-600">
									{githubStatus?.available
										? "Choose an authorized repository in Settings to begin tracking revisions."
										: "Check GitHub App availability in Settings."}
								</p>
							</section>
						)}
						<div className="panel space-y-4">
							<button
								type="button"
								className="inline-flex items-center gap-2 text-sm font-semibold text-blue-700"
								onClick={() => navigate("settings")}
							>
								{githubStatus?.available
									? githubStatus.linked
										? "Connect a GitHub repository"
										: "Link your GitHub account"
									: "Check GitHub settings"}
								<Icon name="arrow" size={16} />
							</button>
							<details className="border-t border-slate-200 pt-3">
								<summary className="text-sm font-medium">
									Create another project
								</summary>
								<div className="mt-4">{projectForm}</div>
							</details>
						</div>
					</>
				))}
			{section === "findings" ? (
				<div className="space-y-4">
					{findings.length === 0 ? (
						<StateBanner
							state="empty"
							title="No findings recorded"
							detail="Check coverage in Commits & Scans before drawing conclusions."
						/>
					) : (
						<>
							<div className="flex flex-wrap items-center justify-between gap-3 text-sm">
								<label className="flex flex-wrap items-center gap-3 font-medium">
									Filter findings
									<input
										type="search"
										className="rounded-lg border border-slate-300 bg-white px-3 py-2 font-normal"
										placeholder="Category, status, severity…"
										value={findingQuery}
										onChange={(e) => {
											setFindingQuery(e.target.value);
											setActiveFinding(null);
											findingRequest.current++;
											setFindingLoading(false);
											setDrawerError(null);
										}}
									/>
								</label>
								<p role="status" className="text-slate-600">
									{visibleFindings.length} of {findings.length} loaded ·{" "}
									{report?.findings.total} tracked
								</p>
							</div>
							{!visibleFindings.length ? (
								<StateBanner
									state="empty"
									title="No matching findings"
									action={
										<button
											type="button"
											className="text-blue-700"
											onClick={() => setFindingQuery("")}
										>
											Clear filter
										</button>
									}
								/>
							) : (
								<div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
									<table
										aria-label="Repository findings"
										className="responsive-records w-full text-left text-sm"
									>
										<thead className="border-b border-slate-200 bg-slate-50 font-mono text-[11px] uppercase text-slate-600">
											<tr>
												<th className="px-3 py-2">Priority</th>
												<th className="px-3 py-2">Severity</th>
												<th className="px-3 py-2">Category</th>
												<th className="px-3 py-2">Scanner</th>
												<th className="px-3 py-2">Status</th>
												<th className="px-3 py-2">Occurrences</th>
												<th className="px-3 py-2">Actions</th>
											</tr>
										</thead>
										<tbody className="divide-y divide-slate-100">
											{visibleFindings.map((f) => (
												<tr key={f.id}>
													<td data-label="Priority" className="px-3 py-2">
														<Badge value={f.priority || "NONE"} />
													</td>
													<td data-label="Severity" className="px-3 py-2">
														<Badge value={f.severity || "UNREPORTED"} />
													</td>
													<td
														data-label="Category"
														id={`category-${f.id}`}
														className="px-3 py-2 font-medium"
													>
														{f.category}
													</td>
													<td
														data-label="Scanner"
														className="px-3 py-2 font-mono"
													>
														{f.detection_source}
													</td>
													<td data-label="Status" className="px-3 py-2">
														<Badge value={f.status} />
													</td>
													<td
														data-label="Occurrences"
														className="px-3 py-2 font-mono"
													>
														{f.occurrence_count}
													</td>
													<td data-label="" className="px-3 py-2 text-right">
														<button
															type="button"
															aria-expanded={activeFinding?.id === f.id}
															aria-describedby={`category-${f.id}`}
															onClick={(e) => {
																inspectButton.current = e.currentTarget;
																if (activeFinding?.id === f.id)
																	drawer.current?.focus();
																else {
																	setActiveFinding(null);
																	void openFinding(f.id);
																}
															}}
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
						</>
					)}
					{findingLoading && !activeFinding && (
						<StateBanner state="loading" title="Loading finding details" />
					)}
					{drawerError && !activeFinding && (
						<StateBanner
							state="error"
							title="Could not inspect finding"
							detail={drawerError.message}
						/>
					)}
					{activeFinding ? (
						<FindingDrawer
							key={activeFinding.id}
							finding={activeFinding}
							guidance={guidance}
							scans={scans}
							verifyResult={verifyResult}
							busy={busy || findingLoading}
							onRefresh={() => openFinding(activeFinding.id)}
							error={drawerError}
							drawerRef={drawer}
							onClose={closeFinding}
							onStatusChange={async (status, rationale, scanId) => {
								const sequence = findingRequest.current;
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
									if (sequence === findingRequest.current)
										setActiveFinding(updated);
									await loadRepoData(selectedRepoId);
									return true;
								} catch (err) {
									if (sequence === findingRequest.current)
										setDrawerError(failure(err));
									return false;
								} finally {
									setBusy(false);
								}
							}}
							onAddRemediation={async (description, proposedChange) => {
								const sequence = findingRequest.current;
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
									if (sequence === findingRequest.current)
										await openFinding(activeFinding.id);
									return true;
								} catch (err) {
									if (sequence === findingRequest.current)
										setDrawerError(failure(err));
									return false;
								} finally {
									setBusy(false);
								}
							}}
							onVerifyFix={async (scanId, remId, resolve, note) => {
								const sequence = findingRequest.current;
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
									if (sequence === findingRequest.current)
										await openFinding(activeFinding.id, res);
									await loadRepoData(selectedRepoId);
								} catch (err) {
									if (sequence === findingRequest.current)
										setDrawerError(failure(err));
								} finally {
									setBusy(false);
								}
							}}
						/>
					) : null}
				</div>
			) : null}

			{section === "dependencies" ? (
				graphError ? (
					<StateBanner
						state="error"
						title="Could not load the dependency graph."
						detail={graphError.message}
						action={
							<RetryButton
								label="Retry graph"
								onRetry={() => retryGraph((n) => n + 1)}
								error={graphError}
							/>
						}
					/>
				) : (
					<DependencyGraph key={branchId} data={deps} />
				)
			) : null}

			{section === "commits" ? (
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

			{section === "red-team" ? (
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
												disabled={busy || loadingRepo || !!readError}
												onClick={() => decide(rt, true)}
												className="rounded bg-blue-600 px-2.5 py-1 text-white"
											>
												Approve
											</button>
											<button
												type="button"
												disabled={busy || loadingRepo || !!readError}
												onClick={() => decide(rt, false)}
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

			{section === "report" ? (
				<ReportPanel
					branchId={branchId}
					report={report}
					onDefectDojoExport={handleDefectDojoExport}
				/>
			) : null}

			{section === "settings" ? (
				<div className="grid gap-6 md:grid-cols-2">
					<form
						onSubmit={saveProfile}
						className="space-y-3 rounded-lg border border-slate-200 bg-white p-5"
					>
						<h2 className="text-base font-semibold">Profile settings</h2>
						{profileError && (
							<StateBanner
								state="error"
								title={
									profileCheckRequired
										? "Profile update unconfirmed"
										: "Could not update profile"
								}
								detail={profileError.message}
								action={
									profileCheckRequired &&
									!busy && (
										<RetryButton
											label="Check saved profile"
											error={profileError}
											onRetry={checkSavedProfile}
										/>
									)
								}
							/>
						)}
						<label htmlFor="profile-name" className="block text-sm font-medium">
							Display name
						</label>
						<input
							type="text"
							required
							value={profileName}
							onChange={(e) => setProfileName(e.target.value)}
							id="profile-name"
							maxLength={120}
							autoComplete="name"
							className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
						/>
						<p className="text-xs text-slate-600">{user.email}</p>
						<button
							type="submit"
							disabled={busy || profileDelay > 0 || !!profileCheckRequired}
							className="rounded-md bg-blue-600 px-3 py-1.5 text-sm font-medium text-white"
						>
							Save profile
						</button>
					</form>
					<div className="space-y-3 rounded-lg border border-slate-200 bg-white p-5">
						<h2 className="text-sm font-semibold">GitHub App integration</h2>
						{githubError ? (
							<StateBanner
								state="error"
								title="Integration status unavailable"
								detail={githubError.message}
								action={
									<RetryButton
										error={githubError}
										label="Retry GitHub status"
										onRetry={loadGithub}
									/>
								}
							/>
						) : githubStatus === null ? (
							<StateBanner state="loading" title="Checking GitHub status" />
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
		</Workspace>
	);
}
