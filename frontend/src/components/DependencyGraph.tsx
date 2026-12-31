import { useMemo, useState } from "react";
import type { DependencyGraphData } from "../api";
import { StateBanner, shortSha } from "./StatusViews";

interface LayoutNode {
	path: string;
	x: number;
	y: number;
	inDegree: number;
	outDegree: number;
}

function layoutNodes(data: DependencyGraphData): LayoutNode[] {
	const inDeg = new Map<string, number>();
	const outDeg = new Map<string, number>();
	for (const node of data.nodes) {
		inDeg.set(node.path, 0);
		outDeg.set(node.path, 0);
	}
	for (const edge of data.edges) {
		outDeg.set(edge.source, (outDeg.get(edge.source) || 0) + 1);
		inDeg.set(edge.target, (inDeg.get(edge.target) || 0) + 1);
	}
	const cols = Math.max(
		1,
		Math.min(4, Math.ceil(Math.sqrt(data.nodes.length))),
	);
	return data.nodes.map((node, index) => {
		const col = index % cols;
		const row = Math.floor(index / cols);
		return {
			path: node.path,
			x: 110 + col * 210,
			y: 55 + row * 72,
			inDegree: inDeg.get(node.path) || 0,
			outDegree: outDeg.get(node.path) || 0,
		};
	});
}

export function DependencyGraph({
	data,
}: {
	data: DependencyGraphData | null;
}) {
	const [selected, setSelected] = useState<string | null>(null);
	const [filter, setFilter] = useState("");

	const nodes = useMemo(() => (data ? layoutNodes(data) : []), [data]);
	const byPath = useMemo(() => new Map(nodes.map((n) => [n.path, n])), [nodes]);

	if (!data) {
		return (
			<StateBanner
				state="unavailable"
				title="Dependency graph unavailable"
				detail="Select a synchronized repository branch to load its persisted import graph."
			/>
		);
	}
	if (!data.available) {
		return (
			<StateBanner
				state="unavailable"
				title="Import graph not prepared"
				detail={`Reason: ${data.reason || "graph_unavailable"} · Branch ${data.branch_name} (${shortSha(data.commit_sha)}). Import graphs are prepared explicitly by an operator.`}
			/>
		);
	}
	if (data.nodes.length === 0) {
		return (
			<StateBanner
				state="empty"
				title="No source files recorded in this graph"
				detail={`Extractor ${data.extractor} · Commit ${shortSha(data.commit_sha)}`}
			/>
		);
	}

	const gapEntries = Object.entries(data.gaps || {});
	const maxRow = Math.max(
		1,
		Math.ceil(
			data.nodes.length /
				Math.max(1, Math.min(4, Math.ceil(Math.sqrt(data.nodes.length)))),
		),
	);
	const width = 880;
	const height = Math.max(200, maxRow * 72 + 50);

	const visibleEdges = data.edges.filter(
		(e) =>
			(!filter ||
				e.source.toLowerCase().includes(filter.toLowerCase()) ||
				e.target.toLowerCase().includes(filter.toLowerCase())) &&
			(!selected || e.source === selected || e.target === selected),
	);

	return (
		<div className="space-y-4">
			<div className="flex flex-wrap items-center justify-between gap-3">
				<div className="text-xs text-slate-600">
					Branch <strong>{data.branch_name}</strong> · Commit{" "}
					<code className="font-mono">{shortSha(data.commit_sha)}</code> ·{" "}
					{data.nodes.length} nodes · {data.edges.length} import edges ·
					Extractor <code className="font-mono">{data.extractor}</code>
				</div>
				<input
					type="search"
					value={filter}
					onChange={(e) => setFilter(e.target.value)}
					placeholder="Filter edges by path..."
					aria-label="Filter dependency edges by path"
					className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm focus:border-blue-600"
				/>
			</div>

			{data.truncated || gapEntries.length > 0 ? (
				<StateBanner
					state="partial"
					title="Static import graph has explicit gaps"
					detail={[
						data.truncated
							? "Display truncated to bounded node/edge limits."
							: "",
						gapEntries.length
							? `Parser gaps: ${gapEntries.map(([k, v]) => `${k} (${v})`).join(", ")}.`
							: "",
						"These imports show possible file dependencies. Runtime data flow may differ.",
					]
						.filter(Boolean)
						.join(" ")}
				/>
			) : null}

			<fieldset className="flex min-w-0 max-h-48 flex-wrap gap-1.5 overflow-y-auto p-2">
				<legend className="sr-only">Select file node</legend>
				{nodes.map((node) => {
					const isSelected = selected === node.path;
					return (
						<button
							key={node.path}
							type="button"
							aria-pressed={isSelected}
							onClick={() => setSelected(isSelected ? null : node.path)}
							className={`rounded border px-2 py-1 font-mono text-[11px] ${isSelected ? "border-blue-600 bg-blue-50 text-blue-800" : "border-slate-200 bg-white text-slate-700 hover:bg-slate-50"}`}
						>
							{node.path} ({node.inDegree} in / {node.outDegree} out)
						</button>
					);
				})}
			</fieldset>

			<div className="max-h-[55vh] overflow-auto rounded-lg border border-slate-200 bg-white p-3">
				<svg
					role="img"
					aria-label={`Static import graph for branch ${data.branch_name}`}
					viewBox={`0 0 ${width} ${height}`}
					className="min-w-[640px] w-full"
				>
					<defs>
						<marker
							id="arrow"
							viewBox="0 0 10 10"
							refX="9"
							refY="5"
							markerWidth="6"
							markerHeight="6"
							orient="auto-start-reverse"
						>
							<path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
						</marker>
					</defs>
					{visibleEdges.map((edge) => {
						const src = byPath.get(edge.source);
						const dst = byPath.get(edge.target);
						if (!src || !dst) return null;
						const highlighted =
							selected !== null &&
							(edge.source === selected || edge.target === selected);
						return (
							<line
								key={`${edge.source}:${edge.target}:${edge.line ?? 0}`}
								x1={src.x}
								y1={src.y}
								x2={dst.x}
								y2={dst.y}
								stroke={highlighted ? "#2455ec" : "#94a3b8"}
								strokeWidth={highlighted ? 2 : 1.2}
								strokeOpacity={highlighted ? 0.95 : 0.65}
								markerEnd="url(#arrow)"
							/>
						);
					})}
					{nodes.map((node) => {
						const isSelected = selected === node.path;
						const label =
							node.path.length > 22 ? `…${node.path.slice(-21)}` : node.path;
						return (
							<g key={node.path} transform={`translate(${node.x},${node.y})`}>
								<rect
									x={-90}
									y={-20}
									width={180}
									height={40}
									rx={8}
									fill={isSelected ? "#eff6ff" : "#f8fafc"}
									stroke={isSelected ? "#2455ec" : "#cbd5e1"}
									strokeWidth={isSelected ? 2 : 1}
								/>
								<text
									textAnchor="middle"
									dominantBaseline="middle"
									fontSize="11"
									fontFamily="ui-monospace, monospace"
									fill="#0f172a"
								>
									{label}
								</text>
							</g>
						);
					})}
				</svg>
			</div>

			<div className="overflow-x-auto rounded-lg border border-slate-200 bg-white">
				<table aria-label="Import edges" className="w-full text-left text-xs">
					<thead className="border-b border-slate-200 bg-slate-50 font-mono text-[11px] uppercase text-slate-600">
						<tr>
							<th className="px-3 py-2">Source file</th>
							<th className="px-3 py-2">Imports</th>
							<th className="px-3 py-2">Line</th>
						</tr>
					</thead>
					<tbody className="divide-y divide-slate-100">
						{visibleEdges.length === 0 ? (
							<tr>
								<td colSpan={3} className="px-3 py-4 text-slate-500">
									No matching import edges.
								</td>
							</tr>
						) : (
							visibleEdges.map((edge) => (
								<tr key={`${edge.source}->${edge.target}:${edge.line ?? 0}`}>
									<td className="px-3 py-2 font-mono">{edge.source}</td>
									<td className="px-3 py-2 font-mono">{edge.target}</td>
									<td className="px-3 py-2 font-mono">{edge.line ?? "—"}</td>
								</tr>
							))
						)}
					</tbody>
				</table>
			</div>
		</div>
	);
}
