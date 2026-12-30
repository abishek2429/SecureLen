const shield =
	"M0 -154 Q76 -108 138 -100 C138 32 125 104 0 174 C-125 104 -138 32 -138 -100 Q-76 -108 0 -154Z";
const contours = Array.from({ length: 38 }, (_, i) => i);

export default function App() {
	return (
		<div className="mx-auto flex min-h-svh max-w-7xl flex-col px-[6vw]">
			<header className="flex items-center justify-between border-b border-blue-950/15 py-7">
				<div className="flex items-center gap-2 text-xl font-bold tracking-tight">
					<svg
						aria-hidden="true"
						viewBox="-165 -170 330 360"
						width="30"
						fill="#2455ec"
					>
						<path d={shield} />
						<path
							d="M-60 0L-15 45L65 -45"
							fill="none"
							stroke="white"
							strokeWidth="26"
						/>
					</svg>
					SecureLen
				</div>
				<span className="font-mono text-xs tracking-widest">PHASE 01</span>
			</header>
			<main className="grid flex-1 items-center gap-8 py-12 md:grid-cols-2">
				<section>
					<p className="mb-6 flex items-center gap-3 font-mono text-xs font-semibold uppercase tracking-widest text-blue-700">
						<span className="h-px w-9 bg-current" />
						Research project
					</p>
					<h1 className="text-[clamp(3.5rem,8vw,7.8rem)] leading-none font-semibold tracking-[-0.075em]">
						Secure<span className="text-blue-600">Len</span>
					</h1>
					<p className="mt-7 max-w-md text-xl leading-relaxed text-slate-600">
						Continuous security assessment for evolving codebases. Our goal is
						to trace each change through its dependencies and focus reviews
						where they matter.
					</p>
				</section>
				<figure aria-hidden="true" className="mx-auto w-full max-w-lg">
					<svg
						aria-hidden="true"
						viewBox="-230 -220 460 460"
						fill="none"
						stroke="#2057f5"
						strokeWidth="1.6"
					>
						{contours.map((i) => (
							<path
								key={i}
								d={shield}
								transform={`rotate(${i * 1.7}) scale(${1.14 - i * 0.023})`}
								vectorEffect="non-scaling-stroke"
							/>
						))}
					</svg>
				</figure>
			</main>
			<footer className="flex justify-between border-t border-blue-950/15 py-6 font-mono text-xs text-slate-600">
				<span>Project foundation</span>
				<span>Scanning unavailable</span>
			</footer>
		</div>
	);
}
