import { afterEach, describe, expect, it, vi } from "vitest";
import { api, refreshSession } from "./api";
import { credentials, endSession, install } from "./session";

afterEach(() => {
	const current = credentials();
	if (current) endSession(current.session_id);
	vi.unstubAllGlobals();
	vi.useRealTimers();
});

describe("request recovery", () => {
	it("propagates a rate limit during renewal without dropping the session or repeating the write", async () => {
		install({ access_token: "expired", session_id: "test" });
		const send = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				Response.json(
					{ code: "unauthorized" },
					{ status: 401, headers: { "WWW-Authenticate": "Bearer" } },
				),
			)
			.mockResolvedValueOnce(
				new Response("private proxy detail", {
					status: 429,
					headers: { "Retry-After": "12" },
				}),
			);
		vi.stubGlobal("fetch", send);
		await expect(api.createProject("example")).rejects.toMatchObject({
			status: 429,
			message: expect.stringContaining("12 seconds"),
			uncertain: false,
		});
		expect(credentials()?.session_id).toBe("test");
		expect(send).toHaveBeenCalledTimes(2);
	});

	it("shares the retry deadline for parallel reads and allows renewal afterwards", async () => {
		vi.useFakeTimers();
		install({ access_token: "expired", session_id: "same" });
		const denied = () =>
			Response.json(
				{ code: "unauthorized" },
				{ status: 401, headers: { "WWW-Authenticate": "Bearer" } },
			);
		const send = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(denied())
			.mockResolvedValueOnce(denied())
			.mockResolvedValueOnce(
				new Response(null, { status: 429, headers: { "Retry-After": "5" } }),
			)
			.mockResolvedValueOnce(
				Response.json({ session_id: "same", access_token: "renewed" }),
			);
		vi.stubGlobal("fetch", send);
		const results = await Promise.allSettled([api.me(), api.projects()]);
		for (const result of results)
			expect(result).toMatchObject({
				status: "rejected",
				reason: { status: 429 },
			});
		expect(send).toHaveBeenCalledTimes(3);
		vi.advanceTimersByTime(5000);
		await expect(refreshSession()).resolves.toBe(true);
		expect(send).toHaveBeenCalledTimes(4);
	});

	it("keeps an unconfirmed sign-out visible when the gateway returns a non-API 401", async () => {
		install({ access_token: "current", session_id: "same" });
		const send = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(new Response("upstream login", { status: 401 }));
		vi.stubGlobal("fetch", send);
		await expect(api.logout()).rejects.toMatchObject({ status: 401 });
		expect(credentials()?.session_id).toBe("same");
	});

	it("treats a client timeout and unexpected empty success as uncertain writes", async () => {
		const send = vi
			.fn<typeof fetch>()
			.mockRejectedValueOnce(new DOMException("timeout", "TimeoutError"))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		vi.stubGlobal("fetch", send);
		await expect(api.updateProfile("name")).rejects.toMatchObject({
			status: 408,
			uncertain: true,
		});
		expect(send.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal);
		await expect(api.createProject("name")).rejects.toMatchObject({
			uncertain: true,
		});
		expect(send).toHaveBeenCalledTimes(2);
	});

	it("reads an HTTP-date and ignores an invalid Retry-After", async () => {
		vi.useFakeTimers();
		vi.setSystemTime(new Date("2026-01-01T00:00:00Z"));
		const send = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				new Response(null, {
					status: 503,
					headers: { "Retry-After": "Thu, 01 Jan 2026 00:00:15 GMT" },
				}),
			)
			.mockResolvedValueOnce(
				new Response(null, { status: 429, headers: { "Retry-After": "-1" } }),
			);
		vi.stubGlobal("fetch", send);
		await expect(api.projects()).rejects.toMatchObject({
			status: 503,
			retryAt: Date.now() + 15000,
			uncertain: false,
		});
		await expect(api.projects()).rejects.toMatchObject({
			status: 429,
			retryAt: undefined,
		});
	});

	it("distinguishes a missing session from an interrupted restore", async () => {
		const send = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				Response.json(
					{ code: "unauthorized" },
					{ status: 401, headers: { "WWW-Authenticate": "Bearer" } },
				),
			)
			.mockRejectedValueOnce(new TypeError("private network details"));
		vi.stubGlobal("fetch", send);
		await expect(refreshSession()).resolves.toBe(false);
		await expect(refreshSession()).rejects.toMatchObject({
			status: 0,
			uncertain: false,
		});
	});

	it.each([408, 500, 502, 503, 504])(
		"treats HTTP %i on a write as unconfirmed",
		async (status) => {
			const send = vi
				.fn<typeof fetch>()
				.mockResolvedValue(new Response("private gateway detail", { status }));
			vi.stubGlobal("fetch", send);
			await expect(api.updateProfile("Name")).rejects.toMatchObject({
				status,
				uncertain: true,
				message: expect.not.stringContaining("private"),
			});
			expect(send).toHaveBeenCalledOnce();
		},
	);

	it("never replays a dropped, unreadable or proxy-rejected write", async () => {
		install({ access_token: "active", session_id: "test" });
		const send = vi
			.fn<typeof fetch>()
			.mockRejectedValueOnce(new TypeError("private details"))
			.mockResolvedValueOnce(new Response("{", { status: 201 }))
			.mockResolvedValueOnce(new Response("upstream login", { status: 401 }));
		vi.stubGlobal("fetch", send);
		await expect(api.archiveProject("id")).rejects.toMatchObject({
			uncertain: true,
		});
		await expect(api.createProject("name")).rejects.toMatchObject({
			uncertain: true,
		});
		await expect(api.createProject("name")).rejects.toMatchObject({
			status: 401,
		});
		expect(send).toHaveBeenCalledTimes(3);
	});
});
