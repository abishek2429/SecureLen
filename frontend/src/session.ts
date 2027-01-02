// The cookie is shared. Bearers belong to one document and never cross the channel.
const name = "securelen.auth.v1";
const channel =
	typeof window !== "undefined" && typeof BroadcastChannel !== "undefined"
		? new BroadcastChannel(name)
		: null;

let tail: Promise<void> = Promise.resolve();
export async function withSessionLock<T>(work: () => Promise<T>): Promise<T> {
	if (typeof navigator !== "undefined" && navigator.locks) {
		return await navigator.locks.request(name, work);
	}
	// Without Web Locks the server still enforces single use across tabs.
	const result = tail.then(work);
	tail = result.then(
		() => undefined,
		() => undefined,
	);
	return result;
}

export interface Credentials {
	access_token: string;
	session_id: string;
}

let current: Credentials | null = null;
let generation = 0;
const listeners = new Set<() => void>();

export function credentials() {
	return current;
}

export function sessionGeneration() {
	return generation;
}

export function subscribeSession(listener: () => void) {
	listeners.add(listener);
	return () => listeners.delete(listener);
}

export function install(next: Credentials, login = false) {
	current = next;
	if (login) channel?.postMessage({ type: "login", id: next.session_id });
}

export function endSession(id: string, notify = true) {
	if (current?.session_id !== id) return;
	current = null;
	generation++;
	if (notify) channel?.postMessage({ type: "logout", id });
	for (const listener of listeners) listener();
}

if (channel) {
	channel.onmessage = ({ data }) => {
		if (!current || typeof data?.id !== "string") return;
		if (data.type === "logout" && data.id === current.session_id)
			endSession(current.session_id, false);
		if (data.type === "login" && current && data.id !== current.session_id)
			endSession(current.session_id, false);
	};
}
