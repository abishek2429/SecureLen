import {
	type Credentials,
	credentials,
	endSession,
	install,
	withSessionLock,
} from "./session";

/**
 * Typed SecureLen API v1 client.
 * Access tokens stay in module memory only; never persisted in Web Storage.
 */

export interface ApiErrorShape {
	code: string;
	message: string;
	request_id?: string;
}

export class ApiError extends Error {
	status: number;
	code: string;
	requestId?: string;

	constructor(
		status: number,
		code: string,
		message: string,
		requestId?: string,
		readonly retryAt?: number,
		readonly uncertain = false,
	) {
		super(message);
		this.name = "ApiError";
		this.status = status;
		this.code = code;
		this.requestId = requestId;
	}
}

export interface Profile {
	id: string;
	email: string;
	display_name: string;
	created_at: string;
}

export interface Project {
	id: string;
	name: string;
	description: string | null;
	created_at: string;
}

export interface Page<T> {
	items: T[];
	total: number;
	limit: number;
	offset: number;
}

export interface GitHubStatus {
	available: boolean;
	linked: boolean;
}

export interface GitHubPage<T> {
	items: T[];
	page: number;
	per_page: number;
	has_more: boolean;
}

export interface Installation {
	id: number;
	account: string;
	suspended: boolean;
}

interface GitHubMetadata {
	id: number;
	full_name: string;
	url: string;
	default_branch: string;
	visibility: "private" | "public" | "internal";
}

export interface Discovered extends GitHubMetadata {
	connected: boolean;
}

export interface RepositoryLink {
	id: string;
	project_id: string;
	github_repository_id: number;
	github_metadata: GitHubMetadata | null;
	branches: { name: string; monitoring: boolean; missing: boolean }[];
	status: string;
	installation_id: number | null;
	awaiting_initial_assessment: boolean;
}

export function repositoryLabel(repo: RepositoryLink) {
	return (
		repo.github_metadata?.full_name ||
		`Repository #${repo.github_repository_id}`
	);
}

export interface BranchStatus {
	branch: string;
	baseline_scan_id: string | null;
	observed_sha: string | null;
	synchronized_sha: string | null;
	ready_for_assessment: boolean;
	limited: boolean | null;
}

export interface SyncStatus {
	counts: Record<string, number>;
	latest: {
		id: string;
		operation: string;
		status: string;
		failure_code: string | null;
		created_at: string;
	} | null;
	branches: BranchStatus[];
}

export interface CommitRow {
	id: string;
	sha: string;
	committed_at: string;
	created_at: string;
}

export interface ScanProgress {
	state: string;
	reason: string | null;
	version: string;
	requested: number;
	confirmed: number;
	carried: number;
	excluded: number;
	observations: number;
	review_ms: number;
}

export interface ScanRow {
	id: string;
	repository_id: string;
	branch_id: string;
	commit_id: string;
	base_commit_id: string | null;
	scan_type: "FULL" | "INCREMENTAL";
	status: "QUEUED" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED";
	trigger: string;
	created_at: string;
	started_at: string | null;
	completed_at: string | null;
	failure: string | null;
	coverage: "UNKNOWN" | "PARTIAL" | "COMPLETE";
	coverage_details: {
		sha?: string | null;
		limited?: boolean | null;
		limitations?: string[];
		fallback?: string[];
		graph?: boolean;
		tools?: Record<string, ScanProgress>;
	} | null;
}

export interface AdvisoryInfo {
	advisory_id: string | null;
	source: string | null;
	intelligence_status: "advisory_id_only" | "unavailable" | "none";
	summary: string | null;
}

export interface FindingSummary {
	id: string;
	repository_id: string;
	branch_id: string;
	fingerprint: string;
	category: string;
	cwe: string | null;
	severity: "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | null;
	confidence: number | null;
	detection_source: string;
	status:
		| "OPEN"
		| "UNDER_REVIEW"
		| "CONFIRMED"
		| "RESOLVED"
		| "REOPENED"
		| "FALSE_POSITIVE";
	priority: "P1" | "P2" | "P3" | "P4" | null;
	priority_reasons: string[];
	advisory: AdvisoryInfo;
	first_scan_id: string;
	last_scan_id: string;
	first_commit_sha: string | null;
	last_commit_sha: string | null;
	occurrence_count: number;
	remediation_count: number;
	latest_red_team_verdict: string | null;
	created_at: string;
}

export interface OccurrenceItem {
	id: string;
	scan_id: string;
	commit_id: string;
	commit_sha: string;
	path: string;
	start_line: number | null;
	end_line: number | null;
	scanner: string;
	validation: string;
	scan_status: string;
	scan_coverage: string;
	created_at: string;
}

export interface RemediationRow {
	id: string;
	vulnerability_id: string;
	occurrence_id: string | null;
	scan_id: string | null;
	commit_id: string | null;
	description: string;
	source: string;
	proposed_change: string | null;
	priority: string | null;
	advisory_id: string | null;
	verification: "PENDING" | "VERIFIED" | "FAILED";
	created_at: string;
}

export interface RedTeamReviewSummary {
	id: string;
	occurrence_id: string;
	action: string;
	status: string;
	verdict: string | null;
	proof_strength: string | null;
	confidence: number | null;
	created_at: string;
}

export interface FindingDetail extends FindingSummary {
	occurrences: OccurrenceItem[];
	remediations: RemediationRow[];
	red_team_reviews: RedTeamReviewSummary[];
}

export interface GuidanceResponse {
	vulnerability_id: string;
	playbook_key: string;
	summary: string;
	steps: string[];
	verification_hint: string;
	cwe: string | null;
	advisory_id: string | null;
	ai_used: false;
	evidence_grounded: true;
	limitations: string[];
}

export interface FixVerifyResponse {
	vulnerability_id: string;
	verification_scan_id: string;
	commit_sha: string | null;
	remediation_id: string | null;
	result: "VERIFIED_FIXED" | "STILL_PRESENT" | "INCONCLUSIVE";
	checks: Record<string, boolean>;
	finding_status: string;
	remediation_verification: string | null;
	ai_used: false;
	limitations: string[];
}

export interface RedTeamReview {
	id: string;
	vulnerability_id: string;
	occurrence_id: string;
	action: "EVIDENCE_REVIEW" | "ENTRY_POINT_TRACE";
	status: string;
	verdict: string | null;
	confidence: number | null;
	proof_strength: string | null;
	evidence_digest: string | null;
	policy_digest: string;
	entry_points: Array<{
		path: string;
		distance: number;
		chain: string[];
		is_root: boolean;
		reachability: string;
	}> | null;
	trace_limitations: string[] | null;
	failure: string | null;
	created_at: string;
}

export interface DynamicAssessment {
	id: string;
	branch_id: string;
	execution_mode: "LAB_REPORT_IMPORT";
	status: string;
	authorization_ref: string;
	target_origin: string;
	tool_name: string;
	tool_version: string;
	alert_count: number;
	limitations: string[];
	created_at: string;
}

export interface ScanBucket {
	total: number;
	completed: number;
	complete_coverage: number;
	failed: number;
	cancelled: number;
	confirmed_units: number;
	carried_units: number;
}

export interface RepositoryReport {
	generated_at: string;
	repository: {
		id: string;
		project_id: string;
		url: string;
		default_branch: string;
		status: string;
		awaiting_initial_assessment: boolean;
	};
	branches: Array<{
		id: string;
		name: string;
		monitoring: boolean;
		missing: boolean;
		observed_sha: string | null;
		synchronized_sha: string | null;
		baseline_scan_id: string | null;
		stale: boolean;
	}>;
	comparison: {
		full: ScanBucket;
		incremental: ScanBucket;
	};
	findings: {
		total: number;
		by_status: Record<string, number>;
		by_severity: Record<string, number>;
		severity_unknown: number;
	};
	red_team_reviews: Record<string, number>;
	remediations: Record<string, number>;
	dynamic_assessments: {
		imported_reports: number;
		sanitized_alerts: number;
		live_execution_status: string;
	};
	limitations: string[];
}

export interface DependencyGraphData {
	available: boolean;
	branch_id: string;
	branch_name: string;
	commit_sha: string | null;
	extractor: string;
	parsed: number;
	gaps: Record<string, number>;
	nodes: Array<{ path: string; language: string | null }>;
	edges: Array<{ source: string; target: string; line: number | null }>;
	truncated: boolean;
	reason: string | null;
}

const API_BASE =
	(typeof import.meta !== "undefined" && import.meta.env?.VITE_API_BASE) ||
	"/api/v1";

export function isSafeGitHubRedirect(raw: string): boolean {
	try {
		const parsed = new URL(raw);
		return (
			parsed.protocol === "https:" &&
			parsed.hostname === "github.com" &&
			!parsed.username &&
			!parsed.password
		);
	} catch {
		return false;
	}
}

function retryTime(value: string | null): number | undefined {
	if (!value) return;
	const now = Date.now();
	const until = /^\d+$/.test(value)
		? now + Number(value) * 1000
		: value.endsWith(" GMT")
			? Date.parse(value)
			: NaN;
	if (until > now && until - now <= 86400000) return until;
}

function interruption(status: number, write: boolean, response?: Response) {
	const retryAt = retryTime(response?.headers.get("Retry-After") ?? null);
	const uncertain = write && status !== 429;
	const reason =
		status === 429
			? "Too many requests."
			: status === 408
				? "The request timed out."
				: status === 0
					? "Connection interrupted."
					: "Service temporarily unavailable.";
	const delay = retryAt
		? Math.max(1, Math.ceil((retryAt - Date.now()) / 1000))
		: null;
	const guidance = delay
		? `Try again in ${delay} second${delay === 1 ? "" : "s"}.`
		: "Try again later.";
	return new ApiError(
		status,
		status === 429 ? "rate_limited" : "unavailable",
		uncertain
			? `${reason} The change may have been saved. Check its status before submitting again.`
			: `${reason} ${guidance}`,
		response?.headers.get("X-Request-ID") ?? undefined,
		retryAt,
		uncertain,
	);
}

async function send(path: string, options: RequestInit, write: boolean) {
	let res: Response;
	try {
		res = await fetch(`${API_BASE}${path}`, {
			...options,
			credentials: "include",
			redirect: "error",
			signal: AbortSignal.timeout(20000),
		});
	} catch (error) {
		throw interruption(
			error instanceof Error && error.name === "TimeoutError" ? 408 : 0,
			write,
		);
	}
	if (res.status === 408 || res.status === 429 || res.status >= 500)
		throw interruption(res.status, write, res);
	return res;
}

async function readJson<T>(response: Response, write: boolean): Promise<T> {
	try {
		const data = await response.json();
		if (data === null || typeof data !== "object") throw new Error();
		return data;
	} catch {
		throw interruption(0, write);
	}
}

async function parseError(response: Response): Promise<ApiError> {
	const body: Partial<ApiErrorShape> | null = await response
		.json()
		.catch(() => null);
	return new ApiError(
		response.status,
		typeof body?.code === "string" ? body.code : "request_failed",
		typeof body?.message === "string" ? body.message : "Request failed",
		body?.request_id,
	);
}

// Concurrent reads that hit an expired bearer must respect the same cooldown.
const renewalLimits = new WeakMap<Credentials, ApiError>();

async function rotate(previous: Credentials | null): Promise<boolean> {
	const headers = new Headers({ "X-SecureLen": "1" });
	if (previous) headers.set("X-SecureLen-Session", previous.session_id);
	const limit = previous && renewalLimits.get(previous);
	if (limit?.retryAt && limit.retryAt > Date.now()) throw limit;
	const res = await send(
		"/auth/refresh",
		{ method: "POST", headers },
		false,
	).catch((error) => {
		if (previous && error instanceof ApiError && error.retryAt)
			renewalLimits.set(previous, error);
		throw error;
	});
	if (res.status === 401 && res.headers.get("WWW-Authenticate") === "Bearer") {
		const denied = await parseError(res);
		if (denied.code !== "unauthorized") throw denied;
		if (previous) endSession(previous.session_id);
		return false;
	}
	if (!res.ok) throw await parseError(res);
	const next = await readJson<Credentials>(res, false);
	if (!next?.session_id || !next.access_token) throw interruption(0, false);
	if (
		credentials() !== previous ||
		(previous && previous.session_id !== next.session_id)
	)
		return false;
	install(next);
	return true;
}

// Only a new document may restore without an expected session.
export function refreshSession(): Promise<boolean> {
	const previous = credentials();
	return withSessionLock(() =>
		credentials() === previous ? rotate(previous) : Promise.resolve(false),
	);
}

async function request<T>(
	path: string,
	options: RequestInit & { authHeader?: boolean; retry?: boolean } = {},
): Promise<T> {
	const headers = new Headers(options.headers);
	if (options.body && !headers.has("Content-Type")) {
		headers.set("Content-Type", "application/json");
	}
	if (path.startsWith("/auth/")) {
		headers.set("X-SecureLen", "1");
	}
	const sent = options.authHeader === false ? null : credentials();
	if (sent) {
		headers.set("Authorization", `Bearer ${sent.access_token}`);
	}

	const write = Boolean(options.method && options.method !== "GET");
	const res = await send(path, { ...options, headers }, write);

	if (
		res.status === 401 &&
		sent &&
		options.retry !== false &&
		res.headers.get("WWW-Authenticate") === "Bearer"
	) {
		const denied = await parseError(res);
		if (denied.code !== "unauthorized") throw denied;
		// Keep the lock through the retry. Another rotation invalidates this bearer.
		return withSessionLock(async () => {
			const active = credentials();
			if (active?.session_id !== sent.session_id) throw denied;
			if (active === sent && !(await rotate(sent))) throw denied;
			return request<T>(path, { ...options, retry: false });
		});
	}
	if (sent && credentials()?.session_id !== sent.session_id) {
		throw new ApiError(401, "session_changed", "Session ended");
	}
	if (!res.ok) {
		throw await parseError(res);
	}
	if (
		res.status === 204 &&
		(options.method === "DELETE" || path === "/auth/logout")
	) {
		return undefined as T;
	}
	return readJson<T>(res, write);
}

export const api = {
	register: (email: string, password: string, display_name: string) =>
		request<Profile>("/auth/register", {
			method: "POST",
			authHeader: false,
			body: JSON.stringify({ email, password, display_name }),
		}),
	login: (email: string, password: string) =>
		withSessionLock(async () => {
			const data = await request<Credentials>("/auth/login", {
				method: "POST",
				authHeader: false,
				body: JSON.stringify({ email, password }),
			});
			if (!data?.session_id || !data.access_token) throw interruption(0, true);
			install(data, true);
			return data;
		}),
	logout: () => {
		const previous = credentials();
		return withSessionLock(async () => {
			if (!previous || credentials()?.session_id !== previous.session_id)
				return;
			try {
				await request<void>("/auth/logout", {
					method: "POST",
					authHeader: false,
					headers: { "X-SecureLen-Session": previous.session_id },
				});
			} catch (error) {
				if (
					!(
						error instanceof ApiError &&
						error.status === 401 &&
						error.code === "unauthorized"
					)
				)
					throw error;
			}
			endSession(previous.session_id);
		});
	},
	me: () => request<Profile>("/users/me"),
	updateProfile: (display_name: string) =>
		request<Profile>("/users/me", {
			method: "PATCH",
			body: JSON.stringify({ display_name }),
		}),
	projects: () => request<Page<Project>>("/projects?limit=100"),
	createProject: (name: string, description?: string) =>
		request<Project>("/projects", {
			method: "POST",
			body: JSON.stringify({ name, description: description || null }),
		}),
	archiveProject: (projectId: string) =>
		request<void>(`/projects/${projectId}`, { method: "DELETE" }),
	githubStatus: () => request<GitHubStatus>("/integrations/github/status"),
	githubAuthorize: () =>
		request<{ url: string }>("/integrations/github/authorize", {
			method: "POST",
		}),
	githubInstall: () =>
		request<{ url: string }>("/integrations/github/install", {
			method: "POST",
		}),
	installations: (page: number) =>
		request<GitHubPage<Installation>>(
			`/integrations/github/installations?page=${page}&per_page=30`,
		),
	discover: (installationId: number, page: number) =>
		request<GitHubPage<Discovered>>(
			`/integrations/github/installations/${installationId}/repositories?page=${page}&per_page=30`,
		),
	connectRepository: (
		projectId: string,
		data: {
			installation_id: number;
			github_repository_id: number;
			branch: string;
			confirm_authority: true;
		},
	) =>
		request<RepositoryLink>(`/projects/${projectId}/repositories`, {
			method: "POST",
			body: JSON.stringify(data),
		}),
	repositories: (projectId: string) =>
		request<GitHubPage<RepositoryLink>>(
			`/projects/${projectId}/repositories?per_page=100`,
		),
	disconnectRepository: (repoId: string) =>
		request<void>(`/repositories/${repoId}`, { method: "DELETE" }),
	syncStatus: (repoId: string) =>
		request<SyncStatus>(`/repositories/${repoId}/sync/status`),
	requestSync: (repoId: string, branch?: string) =>
		request<{ id: string; status: string }>(`/repositories/${repoId}/sync`, {
			method: "POST",
			body: JSON.stringify(branch ? { branch } : {}),
		}),
	scans: (repoId: string) =>
		request<ScanRow[]>(`/repositories/${repoId}/scans?limit=50`),
	requestScan: (repoId: string, branch?: string) =>
		request<ScanRow>(`/repositories/${repoId}/scans`, {
			method: "POST",
			body: JSON.stringify(branch ? { branch } : {}),
		}),
	commits: (repoId: string) =>
		request<CommitRow[]>(`/repositories/${repoId}/commits?limit=50`),
	findings: (repoId: string, status?: string) =>
		request<Page<FindingSummary>>(
			`/blue-team/repositories/${repoId}/findings?limit=100${status ? `&status=${encodeURIComponent(status)}` : ""}`,
		),
	findingDetail: (vulnId: string) =>
		request<FindingDetail>(`/blue-team/findings/${vulnId}`),
	updateFindingStatus: (
		vulnId: string,
		payload: {
			status: string;
			rationale: string;
			verification_scan_id?: string | null;
			cwe?: string | null;
		},
	) =>
		request<FindingDetail>(`/blue-team/findings/${vulnId}/status`, {
			method: "POST",
			body: JSON.stringify(payload),
		}),
	addRemediation: (
		vulnId: string,
		payload: {
			description: string;
			source: string;
			proposed_change?: string | null;
			occurrence_id?: string | null;
			priority?: string | null;
		},
	) =>
		request<RemediationRow>(`/blue-team/findings/${vulnId}/remediations`, {
			method: "POST",
			body: JSON.stringify(payload),
		}),
	guidance: (vulnId: string) =>
		request<GuidanceResponse>(`/remediation/findings/${vulnId}/guidance`),
	verifyFix: (
		vulnId: string,
		payload: {
			verification_scan_id: string;
			remediation_id?: string | null;
			resolve_if_verified?: boolean;
			note: string;
		},
	) =>
		request<FixVerifyResponse>(`/remediation/findings/${vulnId}/verify`, {
			method: "POST",
			body: JSON.stringify(payload),
		}),
	redTeamReviews: (repoId: string) =>
		request<Page<RedTeamReview>>(
			`/red-team/reviews?repository_id=${encodeURIComponent(repoId)}&limit=100`,
		),
	decideRedTeam: (
		reviewId: string,
		payload: {
			verdict: string;
			evidence_digest: string;
			confidence?: number | null;
			decision_note: string;
		},
	) =>
		request<RedTeamReview>(`/red-team/reviews/${reviewId}/decision`, {
			method: "POST",
			body: JSON.stringify(payload),
		}),
	approveRedTeam: (reviewId: string, policy_digest: string) =>
		request<RedTeamReview>(`/red-team/reviews/${reviewId}/approve`, {
			method: "POST",
			body: JSON.stringify({ policy_digest }),
		}),
	denyRedTeam: (reviewId: string, decision_note: string) =>
		request<RedTeamReview>(`/red-team/reviews/${reviewId}/deny`, {
			method: "POST",
			body: JSON.stringify({ decision_note }),
		}),
	dynamicAssessments: (repoId: string) =>
		request<Page<DynamicAssessment>>(
			`/dynamic/repositories/${repoId}/assessments?limit=50`,
		),
	reportSummary: (repoId: string) =>
		request<RepositoryReport>(`/reports/repositories/${repoId}/summary`),
	dependencies: (repoId: string, branchId?: string) =>
		request<DependencyGraphData>(
			`/reports/repositories/${repoId}/dependencies${branchId ? `?branch_id=${encodeURIComponent(branchId)}` : ""}`,
		),
	defectDojoExport: (repoId: string, branchId: string, tool: string) =>
		request<Record<string, unknown>>(
			`/blue-team/repositories/${repoId}/export/defectdojo?branch_id=${encodeURIComponent(branchId)}&tool=${encodeURIComponent(tool)}`,
		),
};
