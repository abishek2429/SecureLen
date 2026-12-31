import { type ReactNode, useEffect, useRef, useState } from "react";
import { type Project, type RepositoryLink, repositoryLabel } from "../api";
import { Icon } from "./Icon";
import { ShieldMark } from "./StatusViews";

export type Tab =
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

export function Workspace({
	tab,
	navigate,
	projects,
	projectId,
	selectProject,
	repos,
	repoId,
	selectRepo,
	name,
	logout,
	children,
}: {
	tab: Tab;
	navigate: (tab: Tab) => void;
	projects: Project[];
	projectId: string;
	selectProject: (id: string) => void;
	repos: RepositoryLink[];
	repoId: string;
	selectRepo: (id: string) => void;
	name: string;
	logout: () => void;
	children: ReactNode;
}) {
	const [open, setOpen] = useState(false);
	const menu = useRef<HTMLButtonElement>(null);
	const main = useRef<HTMLElement>(null);
	const title = TABS.find((item) => item.id === tab)?.label;
	useEffect(() => {
		document.title = `${title} · SecureLen`;
		main.current?.focus();
		return () => {
			document.title = "SecureLen — Continuous security assessment";
		};
	}, [title]);
	useEffect(() => {
		if (!open) return;
		function onEscape(e: KeyboardEvent) {
			if (e.key === "Escape" && menu.current?.getClientRects().length) {
				setOpen(false);
				menu.current.focus();
			}
		}
		document.addEventListener("keydown", onEscape);
		return () => document.removeEventListener("keydown", onEscape);
	}, [open]);
	return (
		<div className="workspace">
			<a href="#content" className="skip">
				Skip to content
			</a>
			<header className="sidebar">
				<div className="flex items-center justify-between">
					<div className="wordmark">
						<ShieldMark size={30} />
						SecureLen
					</div>
					<button
						type="button"
						ref={menu}
						className="menu-toggle"
						aria-label="Workspace menu"
						aria-expanded={open}
						aria-controls="workspace-controls"
						onClick={() => setOpen(!open)}
					>
						<Icon name={open ? "close" : "menu"} size={23} />
					</button>
				</div>
				<div id="workspace-controls" className={open ? "expanded" : ""}>
					<div className="pickers">
						<label>
							Project
							<select
								aria-label="Active project"
								value={projectId}
								disabled={!projects.length}
								onChange={(e) => selectProject(e.target.value)}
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
						</label>
						<label>
							Repository
							<select
								aria-label="Active repository"
								value={repoId}
								disabled={!repos.length}
								onChange={(e) => selectRepo(e.target.value)}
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
						</label>
					</div>
					<nav aria-label="Workspace navigation">
						{TABS.map((item) => (
							<button
								key={item.id}
								type="button"
								onClick={() => {
									navigate(item.id);
									setOpen(false);
									main.current?.focus();
								}}
								aria-current={item.id === tab ? "page" : undefined}
							>
								<Icon name={item.id} />
								{item.label}
							</button>
						))}
					</nav>
					<div className="account">
						<div className="flex items-center gap-3">
							<span
								aria-hidden="true"
								className="grid size-9 shrink-0 place-items-center rounded-full bg-blue-100 font-semibold text-blue-800"
							>
								{name.slice(0, 1).toUpperCase()}
							</span>
							<strong className="truncate">{name}</strong>
						</div>
						<button type="button" onClick={logout}>
							<Icon name="logout" />
							Sign out
						</button>
					</div>
				</div>
			</header>
			<main ref={main} tabIndex={-1} id="content" aria-labelledby="page-title">
				<div className="mb-7">
					{repoId && tab !== "settings" && (
						<p className="mb-1 text-sm text-slate-600">
							{repos.find((r) => r.id === repoId)?.github_metadata?.full_name}
						</p>
					)}
					<h1 id="page-title" className="text-3xl font-bold tracking-tight">
						{title}
					</h1>
				</div>
				<div className="space-y-5">{children}</div>
			</main>
		</div>
	);
}
