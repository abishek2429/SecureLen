import type { ReactNode } from "react";

export type ViewState =
	"loading" | "empty" | "unavailable" | "error" | "partial" | "stale";

const SHIELD_PATH =
	"M0 -154 Q76 -108 138 -100 C138 32 125 104 0 174 C-125 104 -138 32 -138 -100 Q-76 -108 0 -154Z";

export function ShieldMark({ size = 28 }: { size?: number }) {
	return (
		<svg
			aria-hidden="true"
			viewBox="-165 -170 330 360"
			width={size}
			fill="#2455ec"
		>
			<path d={SHIELD_PATH} />
			<path
				d="M-60 0L-15 45L65 -45"
				fill="none"
				stroke="white"
				strokeWidth="26"
			/>
		</svg>
	);
}

const STATE_STYLES: Record<ViewState, { box: string; label: string }> = {
	loading: {
		box: "border-blue-200 bg-blue-50/70 text-blue-900",
		label: "Loading",
	},
	empty: {
		box: "border-slate-200 bg-white text-slate-700",
		label: "No data",
	},
	unavailable: {
		box: "border-slate-300 bg-slate-100 text-slate-800",
		label: "Unavailable",
	},
	error: {
		box: "border-red-200 bg-red-50 text-red-900",
		label: "Error",
	},
	partial: {
		box: "border-amber-300 bg-amber-50 text-amber-950",
		label: "Partial coverage",
	},
	stale: {
		box: "border-orange-300 bg-orange-50 text-orange-950",
		label: "Stale revision",
	},
};

export function StateBanner({
	state,
	title,
	detail,
	action,
}: {
	state: ViewState;
	title: string;
	detail?: string;
	action?: ReactNode;
}) {
	const style = STATE_STYLES[state];
	return (
		<div
			role={state === "error" ? "alert" : "status"}
			aria-live={state === "loading" ? "polite" : undefined}
			data-state={state}
			className={`flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${style.box}`}
		>
			<div>
				<span className="mr-2 font-mono text-[11px] font-semibold uppercase tracking-wider opacity-80">
					{style.label}
				</span>
				<strong className="font-semibold">{title}</strong>
				{detail ? <p className="mt-0.5 text-xs opacity-90">{detail}</p> : null}
			</div>
			{action ? <div className="shrink-0">{action}</div> : null}
		</div>
	);
}

const BADGE_COLORS: Record<string, string> = {
	CRITICAL: "bg-red-100 text-red-900 border-red-200",
	HIGH: "bg-orange-100 text-orange-900 border-orange-200",
	MEDIUM: "bg-amber-100 text-amber-900 border-amber-200",
	LOW: "bg-sky-100 text-sky-900 border-sky-200",
	INFO: "bg-slate-100 text-slate-700 border-slate-200",
	P1: "bg-red-100 text-red-900 border-red-200",
	P2: "bg-orange-100 text-orange-900 border-orange-200",
	P3: "bg-amber-100 text-amber-900 border-amber-200",
	P4: "bg-slate-100 text-slate-700 border-slate-200",
	COMPLETE: "bg-emerald-100 text-emerald-900 border-emerald-200",
	COMPLETED: "bg-emerald-100 text-emerald-900 border-emerald-200",
	VERIFIED: "bg-emerald-100 text-emerald-900 border-emerald-200",
	VERIFIED_FIXED: "bg-emerald-100 text-emerald-900 border-emerald-200",
	CONFIRMED: "bg-red-100 text-red-900 border-red-200",
	RESOLVED: "bg-emerald-100 text-emerald-900 border-emerald-200",
	REOPENED: "bg-orange-100 text-orange-900 border-orange-200",
	PARTIAL: "bg-amber-100 text-amber-900 border-amber-200",
	FAILED: "bg-red-100 text-red-900 border-red-200",
	STILL_PRESENT: "bg-red-100 text-red-900 border-red-200",
	CONNECTED: "bg-emerald-100 text-emerald-900 border-emerald-200",
	PENDING_APPROVAL: "bg-blue-100 text-blue-900 border-blue-200",
};

export function Badge({ value }: { value: string | null | undefined }) {
	const text = value || "UNKNOWN";
	const cls =
		BADGE_COLORS[text] || "bg-slate-100 text-slate-700 border-slate-200";
	return (
		<span
			className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${cls}`}
		>
			{text}
		</span>
	);
}

export function shortSha(sha: string | null | undefined): string {
	return sha ? sha.slice(0, 10) : "—";
}

export function formatTime(iso: string | null | undefined): string {
	if (!iso) return "—";
	try {
		return new Date(iso).toLocaleString();
	} catch {
		return iso;
	}
}
