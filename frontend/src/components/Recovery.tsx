import { useEffect, useState } from "react";
import { ApiError } from "../api";

export function failure(error: unknown) {
	return error instanceof ApiError
		? error
		: new ApiError(0, "unexpected", "Request failed. Please try again.");
}

// A countdown only changes the controls. It never sends a request.
export function useRetryDelay(error: ApiError | null) {
	const until = error?.retryAt ?? 0;
	const [now, setNow] = useState(Date.now);
	useEffect(() => {
		setNow(Date.now());
		if (until <= Date.now()) return;
		const timer = setInterval(() => {
			const time = Date.now();
			setNow(time);
			if (time >= until) clearInterval(timer);
		}, 1000);
		return () => clearInterval(timer);
	}, [until]);
	return Math.max(0, Math.ceil((until - now) / 1000));
}

export function RetryButton({
	error,
	label,
	onRetry,
}: {
	error: ApiError;
	label: string;
	onRetry: () => void;
}) {
	const remaining = useRetryDelay(error);
	return (
		<button
			type="button"
			className="font-semibold underline disabled:opacity-50"
			disabled={remaining > 0}
			onClick={onRetry}
		>
			{label}
			{remaining > 0 && ` (${remaining}s)`}
		</button>
	);
}
