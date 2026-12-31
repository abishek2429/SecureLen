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
	type Discovered,
	type GitHubPage,
	type Project,
	type RepositoryLink,
} from "../api";

const field =
	"mt-1 block w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm";
const button =
	"rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-50 disabled:opacity-50";

function Picker<T extends { id: number }>({
	label,
	load,
	describe,
	disabled,
	onSelect,
	empty,
}: {
	label: string;
	load: (page: number) => Promise<GitHubPage<T>>;
	describe: (item: T) => string;
	disabled?: (item: T) => boolean;
	onSelect: (item: T | undefined) => void;
	empty: string;
}) {
	const [request, setRequest] = useState({ page: 1 });
	const { page } = request;
	const [data, setData] = useState<GitHubPage<T>>();
	const [error, setError] = useState("");
	useEffect(() => {
		let active = true;
		load(request.page)
			.then((result) => {
				if (active) setData(result);
			})
			.catch((err) => {
				if (active)
					setError(
						err instanceof ApiError
							? err.message
							: "Could not load GitHub data.",
					);
			});
		return () => {
			active = false;
		};
	}, [load, request]);

	function change(next: number) {
		onSelect(undefined);
		setData(undefined);
		setRequest({ page: next });
	}

	if (error)
		return (
			<div role="alert">
				{error}{" "}
				<button
					type="button"
					className={button}
					onClick={() => {
						setError("");
						setRequest({ page });
					}}
				>
					Try again
				</button>
			</div>
		);
	if (!data) return <p role="status">Loading {label.toLowerCase()} options…</p>;
	return (
		<div className="space-y-2">
			{data.items.length === 0 ? (
				<p role="status">{empty}</p>
			) : (
				<label className="block font-medium">
					{label}
					<select
						className={field}
						required
						defaultValue=""
						onChange={(e) =>
							onSelect(
								data.items.find((item) => String(item.id) === e.target.value),
							)
						}
					>
						<option value="">Select {label.toLowerCase()}</option>
						{data.items.map((item) => (
							<option
								key={item.id}
								value={item.id}
								disabled={disabled?.(item) || !Number.isSafeInteger(item.id)}
							>
								{describe(item)}
							</option>
						))}
					</select>
				</label>
			)}
			{(page > 1 || data.has_more) && (
				<div className="flex items-center gap-3">
					<button
						type="button"
						className={button}
						disabled={page === 1}
						onClick={() => change(page - 1)}
					>
						Previous
					</button>
					Page {page}
					<button
						type="button"
						className={button}
						disabled={!data.has_more}
						onClick={() => change(page + 1)}
					>
						Next
					</button>
				</div>
			)}
		</div>
	);
}

type Props = {
	project: Project;
	onConnected: (repo: RepositoryLink, branch: string) => void;
};

function Repositories({
	project,
	onConnected,
	installationId,
}: Props & { installationId: number }) {
	const load = useCallback(
		(page: number) => api.discover(installationId, page),
		[installationId],
	);
	const [repo, setRepo] = useState<Discovered>();
	const [branch, setBranch] = useState("");
	const [confirmed, setConfirmed] = useState(false);
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	const active = useRef(true);
	useEffect(() => {
		active.current = true;
		return () => {
			active.current = false;
		};
	}, []);

	async function submit(event: FormEvent) {
		event.preventDefault();
		if (!repo || !confirmed || !branch.trim() || busy) return;
		setBusy(true);
		setError("");
		try {
			const result = await api.connectRepository(project.id, {
				installation_id: installationId,
				github_repository_id: repo.id,
				branch: branch.trim(),
				confirm_authority: confirmed,
			});
			if (active.current) onConnected(result, branch.trim());
		} catch (err) {
			if (active.current)
				setError(
					err instanceof ApiError
						? err.message
						: "Could not connect the repository.",
				);
		} finally {
			if (active.current) setBusy(false);
		}
	}
	return (
		<form onSubmit={submit}>
			<fieldset className="space-y-4" disabled={busy}>
				<Picker
					label="Repository"
					load={load}
					empty="No repositories available on this page. Check GitHub App access."
					describe={(item) =>
						`${item.full_name} · ${item.visibility}${item.connected ? " · already linked" : ""}`
					}
					onSelect={(item) => {
						setRepo(item);
						setBranch(item?.default_branch ?? "");
						setConfirmed(false);
						setError("");
					}}
				/>
				{repo && (
					<>
						<label className="block font-medium">
							Monitoring branch
							<input
								className={field}
								required
								maxLength={255}
								value={branch}
								onChange={(e) => {
									setBranch(e.target.value);
									setConfirmed(false);
									setError("");
								}}
							/>
						</label>
						<label className="flex items-start gap-2">
							<input
								type="checkbox"
								className="mt-1"
								required
								checked={confirmed}
								onChange={(e) => setConfirmed(e.target.checked)}
							/>
							<span className="break-all">
								I am authorized to assess {repo.full_name} on{" "}
								{branch || "the selected branch"} in {project.name}.
							</span>
						</label>
						{error && (
							<p className="text-red-700" role="alert">
								{error}
							</p>
						)}
						<button
							className="rounded-md bg-blue-600 px-4 py-2 font-medium text-white disabled:opacity-50"
							type="submit"
							disabled={!confirmed || !branch.trim()}
						>
							{busy ? "Connecting…" : "Connect repository"}
						</button>
					</>
				)}
			</fieldset>
		</form>
	);
}

export function ConnectRepository({ project, onConnected }: Props) {
	const [installation, setInstallation] = useState<number>();
	return (
		<section className="space-y-4 border-t border-slate-200 pt-4 text-sm">
			<h3 className="font-semibold">Connect a repository to {project.name}</h3>
			<Picker
				label="GitHub installation"
				load={api.installations}
				describe={(item) =>
					item.account + (item.suspended ? " (suspended)" : "")
				}
				disabled={(item) => item.suspended}
				onSelect={(item) => setInstallation(item?.id)}
				empty="No installations available. Install the App or ask your organization for access."
			/>
			{installation && (
				<Repositories
					key={installation}
					project={project}
					installationId={installation}
					onConnected={onConnected}
				/>
			)}
		</section>
	);
}
