import { type FormEvent, useEffect, useRef, useState } from "react";
import { type ApiError, api, type Profile } from "../api";
import stack from "../assets/revision-stack.svg?no-inline";
import { credentials } from "../session";
import { Icon } from "./Icon";
import { failure, RetryButton, useRetryDelay } from "./Recovery";
import { ShieldMark, StateBanner } from "./StatusViews";

export function SignIn({
	booting,
	restoreError,
	checkSession,
	clearRestoreError,
	onLogin,
}: {
	booting: boolean;
	restoreError: ApiError | null;
	checkSession: () => void;
	clearRestoreError: () => void;
	onLogin: (profile: Profile) => void;
}) {
	const [authMode, setAuthMode] = useState<"login" | "register">("login");
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [displayName, setDisplayName] = useState("");
	const [authError, setAuthError] = useState<ApiError | null>(null);
	const error = authError || restoreError;
	const delay = useRetryDelay(error);

	const [busy, setBusy] = useState(false);
	const [notice, setNotice] = useState<string | null>(null);
	const [visible, setVisible] = useState(false);
	const login = authMode === "login";
	const heading = useRef<HTMLHeadingElement>(null);
	const lastMode = useRef(authMode);
	useEffect(() => {
		if (lastMode.current !== authMode) heading.current?.focus();
		lastMode.current = authMode;
	}, [authMode]);
	async function handleAuth(e: FormEvent) {
		e.preventDefault();
		if (busy || booting || delay) return;
		clearRestoreError();
		setAuthError(null);
		setNotice(null);
		setBusy(true);
		try {
			if (authMode === "register") {
				await api.register(email.trim(), password, displayName.trim());
				setNotice("Account created. Sign in to continue.");
				setAuthMode("login");
				setVisible(false);
			} else {
				await api.login(email.trim(), password);
				const me = await api.me();
				onLogin(me);
				setPassword("");
			}
		} catch (err) {
			setAuthError(failure(err));
		} finally {
			setBusy(false);
		}
	}

	return (
		<main className="auth-layout">
			<section className="auth-art">
				<div className="wordmark">
					<ShieldMark size={34} />
					SecureLen
				</div>
				<div className="auth-intro">
					<img src={stack} width="640" height="420" alt="" />
					<h2>Security across every revision.</h2>
					<p>
						Follow code changes, review findings and verify fixes across your
						repositories.
					</p>
				</div>
			</section>
			<section className="auth-panel">
				<div className="w-full max-w-[400px]">
					<h1
						tabIndex={-1}
						ref={heading}
						className="text-[2rem] font-bold tracking-[-0.04em] text-slate-950"
					>
						{login ? "Welcome back" : "Create your account"}
					</h1>
					<p className="mt-1 text-[15px] text-slate-600">
						{login
							? "Sign in to your SecureLen workspace."
							: "Get started with your SecureLen workspace."}
					</p>
					{booting && (
						<div className="mt-5">
							<StateBanner state="loading" title="Checking existing session" />
						</div>
					)}
					{error && (
						<div className="mt-5">
							<StateBanner
								state="error"
								title={
									restoreError
										? "Session check interrupted"
										: "Authentication error"
								}
								detail={
									error.uncertain
										? login
											? "Sign-in could not be confirmed. Check your session before signing in again."
											: "Registration could not be confirmed. Try signing in before registering again."
										: error.message
								}
								action={
									(restoreError ||
										(login && (error.uncertain || credentials()))) && (
										<RetryButton
											error={error}
											label="Retry session check"
											onRetry={() => {
												setAuthError(null);
												checkSession();
											}}
										/>
									)
								}
							/>
						</div>
					)}
					{notice && (
						<p
							role="status"
							className="mt-5 text-sm font-medium text-emerald-800"
						>
							{notice}
						</p>
					)}
					<form onSubmit={handleAuth} className="mt-8 space-y-5">
						{!login && (
							<label>
								Display name
								<span className="field">
									<Icon name="user" />
									<input
										id="auth-name"
										maxLength={120}
										autoComplete="name"
										required
										placeholder="Your name"
										value={displayName}
										onChange={(e) => setDisplayName(e.target.value)}
									/>
								</span>
							</label>
						)}
						<label>
							Email
							<span className="field">
								<Icon name="mail" />
								<input
									id="auth-email"
									type="email"
									autoComplete="username"
									required
									placeholder="you@example.com"
									value={email}
									onChange={(e) => setEmail(e.target.value)}
								/>
							</span>
						</label>
						<div>
							<label htmlFor="auth-password">Password</label>
							<div className="field">
								<Icon name="lock" />
								<input
									id="auth-password"
									type={visible ? "text" : "password"}
									autoComplete={login ? "current-password" : "new-password"}
									required
									minLength={12}
									maxLength={256}
									aria-describedby={login ? undefined : "password-help"}
									placeholder={
										login ? "Enter your password" : "Choose a password"
									}
									value={password}
									onChange={(e) => setPassword(e.target.value)}
								/>
								<button
									type="button"
									aria-label={visible ? "Hide password" : "Show password"}
									onClick={() => setVisible(!visible)}
									className="grid size-11 place-items-center rounded-md text-slate-500 hover:text-blue-700"
								>
									<Icon name={visible ? "hidden" : "eye"} />
								</button>
							</div>
							{!login && (
								<p id="password-help" className="mt-2 text-xs text-slate-600">
									Use at least 12 characters.
								</p>
							)}
						</div>
						<button
							type="submit"
							disabled={busy || booting || delay > 0}
							className="primary mt-2 w-full"
						>
							{delay > 0
								? `Wait ${delay}s`
								: busy
									? "Please wait…"
									: login
										? "Sign in"
										: "Create account"}{" "}
							<Icon name="arrow" />
						</button>
					</form>
					<p className="mt-6 text-center text-sm text-slate-600">
						{login ? "New to SecureLen?" : "Already have an account?"}{" "}
						<button
							type="button"
							disabled={busy || booting || delay > 0}
							className="font-semibold text-blue-700 hover:underline"
							onClick={() => {
								setAuthMode(login ? "register" : "login");
								setAuthError(null);
								setNotice(null);
								setVisible(false);
								setPassword("");
							}}
						>
							{login ? "Create account" : "Sign in"}
						</button>
					</p>
				</div>
			</section>
		</main>
	);
}
