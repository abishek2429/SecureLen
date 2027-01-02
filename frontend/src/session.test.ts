import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "./api";
import { credentials, endSession, install, sessionGeneration } from "./session";

const initial = { session_id: "session-a", access_token: "first" };
const rotated = { ...initial, access_token: "second" };
const denied = () =>
	Response.json(
		{ code: "unauthorized", message: "Denied" },
		{ status: 401, headers: { "WWW-Authenticate": "Bearer" } },
	);

afterEach(() => {
	const current = credentials();
	if (current) endSession(current.session_id);
	vi.unstubAllGlobals();
});

describe("session coordination", () => {
	it("renews once for overlapping 401s in a tab and retries each write once", async () => {
		install(initial);
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(denied())
			.mockResolvedValueOnce(denied())
			.mockResolvedValueOnce(Response.json(rotated))
			.mockResolvedValueOnce(Response.json({ name: "A" }))
			.mockResolvedValueOnce(Response.json({ name: "B" }));
		vi.stubGlobal("fetch", fetchMock);
		await Promise.all([api.createProject("A"), api.createProject("B")]);
		expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
			"/api/v1/projects",
			"/api/v1/projects",
			"/api/v1/auth/refresh",
			"/api/v1/projects",
			"/api/v1/projects",
		]);
		const headers = fetchMock.mock.calls.map(
			([, init]) => new Headers(init?.headers),
		);
		expect(headers[2].get("X-SecureLen-Session")).toBe(initial.session_id);
		expect(headers[2].has("Authorization")).toBe(false);
		expect(headers.slice(3).map((h) => h.get("Authorization"))).toEqual([
			"Bearer second",
			"Bearer second",
		]);
	});

	it("never retries an old request against a replacement account", async () => {
		install(initial);
		const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(denied());
		vi.stubGlobal("fetch", fetchMock);
		const pending = api.createProject("Private");
		endSession(initial.session_id);
		install({ session_id: "session-b", access_token: "other" });
		await expect(pending).rejects.toMatchObject({ status: 401 });
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(credentials()?.session_id).toBe("session-b");
	});

	it("does not restore a session from a late renewal after logout", async () => {
		install(initial);
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(denied())
			.mockImplementationOnce(async () => {
				endSession(initial.session_id);
				return Response.json(rotated);
			});
		vi.stubGlobal("fetch", fetchMock);
		await expect(api.me()).rejects.toMatchObject({ status: 401 });
		expect(credentials()).toBeNull();
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it("keeps a failed logout retryable and accepts an already ended session", async () => {
		install(initial);
		const generation = sessionGeneration();
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(Response.json({}, { status: 503 }))
			.mockResolvedValueOnce(denied());
		vi.stubGlobal("fetch", fetchMock);
		await expect(api.logout()).rejects.toMatchObject({ status: 503 });
		expect(credentials()).toBe(initial);
		expect(sessionGeneration()).toBe(generation);
		await api.logout();
		expect(sessionGeneration()).toBe(generation + 1);
		expect(credentials()).toBeNull();
	});
});
