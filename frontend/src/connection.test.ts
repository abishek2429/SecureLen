import { afterEach, describe, expect, it, vi } from "vitest";
import { api, type RepositoryLink, repositoryLabel } from "./api";

import { endSession, install } from "./session";

const link: RepositoryLink = {
	id: "link-id",
	project_id: "project-id",
	github_repository_id: 21,
	github_metadata: {
		id: 21,
		full_name: "org/project",
		visibility: "private",
		url: "https://github.com/org/project",
		default_branch: "main",
	},
	branches: [{ name: "Dev", monitoring: true, missing: false }],
	status: "CONNECTED",
	installation_id: 11,
	awaiting_initial_assessment: true,
};

afterEach(() => {
	endSession("fixture-session");
	vi.unstubAllGlobals();
});

describe("GitHub connection", () => {
	it("labels nested GitHub metadata and handles missing metadata", () => {
		expect(repositoryLabel(link)).toBe("org/project");
		expect(repositoryLabel({ ...link, github_metadata: null })).toBe(
			"Repository #21",
		);
	});
	it("discovers paginated installations and connects only the confirmed project and branch", async () => {
		const fetchMock = vi
			.fn<typeof fetch>()
			.mockResolvedValueOnce(
				Response.json({
					items: [{ id: 11, account: "org", suspended: false }],
					page: 2,
					per_page: 30,
					has_more: false,
				}),
			)
			.mockResolvedValueOnce(
				Response.json({
					items: [{ ...link.github_metadata, connected: false }],
					page: 1,
					per_page: 30,
					has_more: false,
				}),
			)
			.mockResolvedValueOnce(Response.json(link));
		vi.stubGlobal("fetch", fetchMock);
		install({ access_token: "fixture", session_id: "fixture-session" });
		const installation = (await api.installations(2)).items[0];
		const repo = (await api.discover(installation.id, 1)).items[0];
		expect(
			await api.connectRepository(link.project_id, {
				installation_id: installation.id,
				github_repository_id: repo.id,
				branch: "Dev",
				confirm_authority: true,
			}),
		).toEqual(link);
		expect(fetchMock.mock.calls.map(([path]) => path)).toEqual([
			"/api/v1/integrations/github/installations?page=2&per_page=30",
			"/api/v1/integrations/github/installations/11/repositories?page=1&per_page=30",
			"/api/v1/projects/project-id/repositories",
		]);
		const options = fetchMock.mock.calls[2][1];
		expect(options?.method).toBe("POST");
		expect(new Headers(options?.headers).get("Authorization")).toBe(
			"Bearer fixture",
		);
		expect(JSON.parse(String(options?.body))).toEqual({
			installation_id: 11,
			github_repository_id: 21,
			branch: "Dev",
			confirm_authority: true,
		});
	});
	it("surfaces authorization denial without reporting a connection", async () => {
		vi.stubGlobal(
			"fetch",
			vi
				.fn()
				.mockResolvedValue(
					Response.json(
						{ code: "github_denied", message: "Access denied" },
						{ status: 403 },
					),
				),
		);
		await expect(api.discover(11, 1)).rejects.toMatchObject({ status: 403 });
	});
});
