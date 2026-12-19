import { expect, it, vi } from "vitest";
import { createGithubApi } from "../src/github/api.js";
import { ApiError } from "../src/requests/api.js";

const binding = { id: "b".repeat(43), boundAt: 1700000000 };
const installation = { installationId: 123, accountId: 456, accountLogin: "org", suspended: false, removed: false, binding: null };
const installUrl = "https://github.com/apps/mitomein/installations/new";
const page = { installUrl, installations: [installation] };
it("reads installations and sends binding and unbinding requests without retries", async () => {
  const authorizeUrl = "https://github.com/login/oauth/authorize?state=opaque";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(page))
    .mockResolvedValueOnce(Response.json({ authorizeUrl })).mockResolvedValueOnce(Response.json({ authorizeUrl }));
  const api = createGithubApi(transport);
  await expect(api.installations()).resolves.toEqual(page);
  await expect(api.bind(123)).resolves.toBe(authorizeUrl);
  await expect(api.unbind(binding.id)).resolves.toBe(authorizeUrl);
  for (const [path, init] of transport.mock.calls) {
    expect(path).toMatch(/^\/v1\/console\/github\//);
    expect(init).toMatchObject({ credentials: "same-origin", cache: "no-store", redirect: "error" });
  }
  expect(transport).toHaveBeenNthCalledWith(1, "/v1/console/github/installations", expect.objectContaining({ method: "GET" }));
  expect(transport).toHaveBeenNthCalledWith(2, "/v1/console/github/bindings", expect.objectContaining({ method: "POST", body: JSON.stringify({ installationId: 123 }), headers: { Accept: "application/json", "Content-Type": "application/json" } }));
  expect(transport).toHaveBeenNthCalledWith(3, "/v1/console/github/bindings/unbind", expect.objectContaining({ method: "POST", body: JSON.stringify({ bindingId: binding.id }) }));
});
it.each([
  null, [], {}, { ...page, extra: true }, { installations: [] }, { ...page, installations: null },
  ...[123, "/relative", "javascript:alert(1)", "https://github.com.evil.test/apps/app/installations/new",
    "http://github.com/apps/app/installations/new", "https://user:pass@github.com/apps/app/installations/new",
    `${installUrl}?installation_id=123`, `${installUrl}#fragment`, "https://github.com/apps/app"].map(installUrl => ({ ...page, installUrl })),
  ...[null, [], {}, { ...installation, extra: true },
    ...["123", 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1].map(installationId => ({ ...installation, installationId })),
    ...["456", null, 0].map(accountId => ({ ...installation, accountId })),
    ...[123, "", null].map(accountLogin => ({ ...installation, accountLogin })),
    { ...installation, suspended: "false" }, { ...installation, removed: 0 },
    ...[{}, [], { ...binding, extra: true }, { ...binding, id: 123 }, { ...binding, id: "" },
      { ...binding, boundAt: "1700000000" }, { ...binding, boundAt: 0 }, { ...binding, boundAt: 9000000000000 }]
      .map(binding => ({ ...installation, binding })),
  ].map(row => ({ ...page, installations: [row] })),
])("rejects malformed installation responses: %j", async data => {
  await expect(createGithubApi(vi.fn<typeof fetch>().mockResolvedValue(Response.json(data))).installations()).rejects.toThrow();
});
it.each([
  {}, [], { authorizeUrl: 123 }, { authorizeUrl: "/relative" },
  { authorizeUrl: "https://github.com/login/oauth/authorize", extra: true },
  { authorizeUrl: "https://user:pass@github.com/login/oauth/authorize" },
  { authorizeUrl: "https://github.com/login/oauth/authorize#fragment" },
])("rejects malformed unbind authorization responses: %j", async data => {
  await expect(createGithubApi(vi.fn<typeof fetch>().mockResolvedValue(Response.json(data))).unbind(binding.id)).rejects.toThrow();
});
it("rejects obsolete immediate unbind responses", async () => {
  await expect(createGithubApi(vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 204 }))).unbind(binding.id)).rejects.toThrow();
});
it("accepts null installation URL and retained bindings for removed installations", async () => {
  const data = { installUrl: null, installations: [{ ...installation, suspended: true, removed: true, binding: { ...binding, id: "sql-binding" } }] };
  await expect(createGithubApi(vi.fn<typeof fetch>().mockResolvedValue(Response.json(data))).installations()).resolves.toEqual(data);
});
it.each(["installations", "bind", "unbind"] as const)("rejects failed %s requests without retries", async operation => {
  const transport = vi.fn<typeof fetch>().mockResolvedValue(new Response("private message", { status: 409 }));
  const api = createGithubApi(transport);
  await expect(operation === "installations" ? api.installations() : operation === "bind" ? api.bind(123) : api.unbind(binding.id)).rejects.toEqual(new ApiError(409));
  expect(transport).toHaveBeenCalledTimes(1);
});
it("rejects non-JSON lists and unsafe binding and unbinding redirects", async () => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(new Response("{}", { headers: { "Content-Type": "text/html" } }))
    .mockResolvedValueOnce(Response.json({ authorizeUrl: "https://evil.test/" }))
    .mockResolvedValueOnce(Response.json({ authorizeUrl: "https://evil.test/" }));
  const api = createGithubApi(transport);
  await expect(api.installations()).rejects.toThrow("Invalid response type");
  await expect(api.bind(123)).rejects.toThrow();
  await expect(api.unbind(binding.id)).rejects.toThrow("Invalid GitHub authorization URL");
});
