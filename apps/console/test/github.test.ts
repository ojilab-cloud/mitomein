import { expect, it, vi } from "vitest";
import { createGithubApi } from "../src/github/api.js";
import { ApiError } from "../src/requests/api.js";

const linked = { userId: 123, login: "octocat", linkedAt: 1700000000 };
it.each([
  null, [], {}, { expectedUserId: null }, { expectedUserId: null, linked: null, extra: true },
  { expectedUserId: "123", linked: null }, { expectedUserId: 0, linked: null },
  { expectedUserId: -1, linked: null }, { expectedUserId: 1.5, linked: null },
  { expectedUserId: Number.MAX_SAFE_INTEGER + 1, linked: null },
  { expectedUserId: 123, linked: [] }, { expectedUserId: 123, linked: {} },
  { expectedUserId: 123, linked: { ...linked, extra: true } },
  { expectedUserId: 123, linked: { ...linked, userId: "123" } },
  { expectedUserId: 123, linked: { ...linked, userId: 124 } },
  { expectedUserId: null, linked },
  { expectedUserId: 123, linked: { ...linked, login: 123 } },
  { expectedUserId: 123, linked: { ...linked, login: "" } },
  { expectedUserId: 123, linked: { ...linked, linkedAt: "1700000000" } },
  { expectedUserId: 123, linked: { ...linked, linkedAt: -1 } },
  { expectedUserId: 123, linked: { ...linked, linkedAt: 9000000000000 } },
])("rejects malformed GitHub identity responses: %j", async data => {
  const api = createGithubApi(vi.fn<typeof fetch>().mockResolvedValue(Response.json(data)));
  await expect(api.identity()).rejects.toThrow();
});
it.each([
  {}, [], { authorizeUrl: 123 }, { authorizeUrl: "/relative" },
  { authorizeUrl: "https://github.com/login/oauth/authorize", extra: true },
  ...["javascript:alert(1)", "http://github.com/login/oauth/authorize", "https://github.com.evil.test/login/oauth/authorize",
    "https://github.com/login/oauth/access_token", "https://user:password@github.com/login/oauth/authorize",
    "https://github.com/login/oauth/authorize#fragment"].map(authorizeUrl => ({ authorizeUrl })),
])("rejects malformed GitHub link responses without navigation: %j", async data => {
  await expect(createGithubApi(vi.fn<typeof fetch>().mockResolvedValue(Response.json(data))).link()).rejects.toThrow();
});
it.each(["identity", "link"] as const)("rejects non-JSON and failed %s responses", async operation => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(new Response("{}", { headers: { "Content-Type": "text/html" } }))
    .mockResolvedValueOnce(new Response(null, { status: 503 }));
  const api = createGithubApi(transport);
  await expect(api[operation]()).rejects.toThrow("Invalid response type");
  await expect(api[operation]()).rejects.toEqual(new ApiError(503));
});
