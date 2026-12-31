const paths = {
	overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
	findings: "M12 3 2 20h20L12 3ZM12 9v4m0 3v.2",
	dependencies: "M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM12 8v4H5v4m7-4h7v4",
	commits:
		"M5 6v12m0-12a2 2 0 1 0 0-4 2 2 0 0 0 0 4Zm0 16a2 2 0 1 0 0-4 2 2 0 0 0 0 4Zm14-12a2 2 0 1 0 0-4 2 2 0 0 0 0 4Zm0 0q0 7-12 9",
	"red-team":
		"M20 12a8 8 0 1 1-16 0 8 8 0 1 1 16 0ZM12 1v5m0 12v5M1 12h5m12 0h5m-9 0a2 2 0 1 1-4 0 2 2 0 1 1 4 0Z",
	report: "M5 2h9l5 5v15H5zM14 2v6h5M9 12h6m-6 4h4",
	settings:
		"M4 7h8m5 0h3M4 17h3m5 0h8M17 7a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0ZM12 17a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0Z",
	mail: "M3 5h18v14H3zM3 6l9 7 9-7",
	lock: "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2",
	user: "M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0ZM4 21a8 7 0 0 1 16 0",
	eye: "M2 12q10-14 20 0-10 14-20 0ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z",
	hidden: "M3 3l18 18M3 9l-1 3q5 7 12 6M10 6q7-1 12 6l-2 3",
	arrow: "M4 12h16m-6-6 6 6-6 6",
	logout: "M11 4H4v16h7M9 12h12m-5-5 5 5-5 5",
	menu: "M3 5h18M3 12h18M3 19h18",
	close: "m5 5 14 14M19 5 5 19",
	folder: "M3 5h7l2 3h9v12H3zM3 11h18",
	refresh: "M20 9a8 8 0 1 0 0 6m0-12v6h-6",
};
export function Icon({
	name,
	size = 19,
}: {
	name: keyof typeof paths;
	size?: number;
}) {
	return (
		<svg
			aria-hidden="true"
			className="shrink-0"
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke="currentColor"
			strokeWidth="1.8"
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<path d={paths[name]} />
		</svg>
	);
}
