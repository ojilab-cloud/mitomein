import { readFileSync } from "node:fs";
import { expect, it, vi } from "vitest";
import { createConsoleApi } from "../src/requests/api.js";
import { parseCliLogin, parseList, parseRequest, parseLocator } from "../src/requests/model.js";
import { fixture } from "./fixtures.js";

const cliLogin = { label: "ssh-host", initiatorIp: "192.0.2.1", initiatorCountry: "JP", createdAt: 100, expiresAt: 700, sessionLifetimeSeconds: 3600 };

it("parses only canonical per-login integer-hour preferences", () => {
  const id = "A".repeat(43);
  for (let hours = 1; hours <= 24; hours++) {
    expect(parseLocator(`#cli-login=${id}&session-ttl=${hours}h`)).toEqual({ kind: "cli-login", id, requestedHours: hours });
  }
  expect(parseLocator(`#cli-login=${id}`)).toEqual({ kind: "cli-login", id });
  expect(parseLocator(`#request=${id}&session-ttl=24h`)).toBeNull();
  for (const value of ["0h", "25h", "1.5h", "01h", "+1h", "24", "24H", "24h\n", "24h&session-ttl=1h", "24h&extra=1", "%32%34h"]) {
    expect(parseLocator(`#cli-login=${id}&session-ttl=${value}`)).toBeNull();
  }
});
it("parses CLI details strictly without adding fragment content", () => {
  expect(parseCliLogin(cliLogin)).toEqual(cliLogin);
  expect(parseCliLogin({ ...cliLogin, maxSessionHours: 24 })).toEqual({ ...cliLogin, maxSessionHours: 24 });
  for (const maxSessionHours of [-1, 25, 1.5, '6', null]) {
    expect(() => parseCliLogin({ ...cliLogin, maxSessionHours })).toThrow();
  }
  expect(parseCliLogin({ ...cliLogin, initiatorIp: null, initiatorCountry: null })).toMatchObject({ initiatorIp: null, initiatorCountry: null });
});
it.each([{ label: "" }, { label: "a".repeat(65) }, { label: "bad\nlabel" }, { expiresAt: 99 }, { createdAt: "100" }, { sessionLifetimeSeconds: 0 }, { initiatorIp: 42 }, { initiatorCountry: [] }, { extra: "secret" }])("rejects invalid CLI details: %j", change => {
  expect(() => parseCliLogin({ ...cliLogin, ...change })).toThrow();
});
it("uses the CLI wire contract with no-store cookies and never sends a code on denial", async () => {
  const transport = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json(cliLogin))
    .mockResolvedValueOnce(Response.json({ status: "approved" }))
    .mockResolvedValueOnce(Response.json({ status: "denied" }))
    .mockResolvedValueOnce(new Response(null, { status: 422 }))
    .mockResolvedValueOnce(new Response(null, { status: 409 }))
    .mockResolvedValueOnce(new Response(null, { status: 403 }));
  const api = createConsoleApi(transport);
  expect(await api.cliLogin("id")).toEqual(cliLogin);
  expect(await api.decideCliLogin("id", { decision: "approve", confirmationCode: "abcd-1234" })).toBe("approved");
  expect(await api.decideCliLogin("id", { decision: "deny" })).toBe("denied");
  expect(await api.decideCliLogin("id", { decision: "approve", confirmationCode: "wrong" })).toBe("incorrect");
  expect(await api.decideCliLogin("id", { decision: "deny" })).toBe("stale");
  await expect(api.decideCliLogin("id", { decision: "deny" })).rejects.toMatchObject({ status: 403 });
  expect(transport.mock.calls[0]?.[0]).toBe("/v1/console/cli-logins/id");
  expect(transport.mock.calls[1]?.[0]).toBe("/v1/console/cli-logins/id/decision");
  expect(JSON.parse(transport.mock.calls[1]?.[1]?.body as string)).toEqual({ decision: "approve", confirmationCode: "abcd-1234" });
  expect(JSON.parse(transport.mock.calls[2]?.[1]?.body as string)).toEqual({ decision: "deny" });
  for (const [, options] of transport.mock.calls) expect(options).toMatchObject({ credentials: "same-origin", cache: "no-store", redirect: "error" });
});

it.each([null, [], {}, { status: "saved" }, { status: ["approved"] }, { status: "approved", extra: true }, { other: "denied" }])("rejects invalid successful CLI decision bodies: %j", async body => {
  const api = createConsoleApi(vi.fn<typeof fetch>().mockResolvedValue(Response.json(body)));
  await expect(api.decideCliLogin("id", { decision: "deny" })).rejects.toThrow();
});
it("rejects non-JSON and malformed JSON CLI decision responses", async () => {
  for (const response of [new Response('{"status":"approved"}'), new Response('{', { headers: { "Content-Type": "application/json" } })]) {
    const api = createConsoleApi(vi.fn<typeof fetch>().mockResolvedValue(response));
    await expect(api.decideCliLogin("id", { decision: "deny" })).rejects.toThrow();
  }
});

it("parses the complete offline request without losing authority or deadlines", () => {
  expect(parseRequest(fixture())).toEqual(fixture());
  expect(parseList({ requests: [fixture()], nextCursor: null }).requests).toHaveLength(1);
  const shared = JSON.parse(readFileSync(new URL("../../../fixtures/console-api/pending.json", import.meta.url), "utf8"));
  expect(parseRequest(shared)).toEqual(shared);
});

it.each([
  { state: "unknown" }, { contentHash: undefined }, { contentHash: "" }, { contentHash: "not-a-hash" },
  { decision: "permit" }, { decision: "deny" }, { resolvedAt: 100 }, { extra: "secret" }, { impacts: [42] },
])("rejects malformed or unsafe request responses: %j", change => {
  expect(() => parseRequest({ ...fixture(), ...change })).toThrow();
});

it.each<{ state: unknown }>([
  { state: ["approved"] }, { state: [["approved"]] }, { state: ["pending"] },
  { state: null }, { state: 123 }, { state: {} }, { state: { toString: "approved" } },
])("rejects non-string states without coercion: %j", ({ state }) => {
  for (const resolvedAt of [null, 123]) {
    const response = { ...fixture(), state, resolvedAt };
    expect(() => parseRequest(response)).toThrow("Unknown request state");
    expect(() => parseList({ requests: [response], nextCursor: null })).toThrow("Unknown request state");
  }
});

it.each([
  { schema: "future" }, { approvalExpiresAt: 1.5 }, { grantExpiresAt: "tomorrow" },
  { providerMaxDurationSeconds: -1 }, { workload: null }, { recipient: "" }, { capabilities: [] },
  { maxIssuances: 0 }, { unexpected: true },
  { capabilities: ["github:repository:30 github:workflows:write"] },
  { capabilities: [{ resource: "repo", operation: "op", extra: true }] },
  { submission: { ...fixture().content.submission, extra: true } },
  { submission: { ...fixture().content.submission, github: null } },
  { submission: { ...fixture().content.submission, grantDurationSeconds: 0 } },
  { issuanceLimit: 1, maxIssuances: undefined }, { providerMaxTokenLifetimeSeconds: 3600, providerMaxDurationSeconds: undefined },
  { github: { ...fixture().content.github, permissions: { contents: "admin" } } },
  { github: { ...fixture().content.github, repositoryIds: [30, 30] } },
])("rejects incomplete or unknown fixed content: %j", change => {
  expect(() => parseRequest({ ...fixture(), content: { ...fixture().content, ...change } })).toThrow();
});

it.each([
  { capabilities: [...fixture().content.capabilities, fixture().content.capabilities[0]] },
  { capabilities: [fixture().content.capabilities[0]] },
  { capabilities: [fixture().content.capabilities[0], { resource: 'github:repository:999', operation: 'github:workflows:write' }] },
  { capabilities: [fixture().content.capabilities[0], { resource: 'github:repository:30', operation: 'github:workflows:read' }] },
  { github: { ...fixture().content.github, permissions: { unknown: 'write' } } },
  { github: { ...fixture().content.github, permissions: { workflows: 'read' } } },
  { submission: { ...fixture().content.submission, idempotencyKey: 'k'.repeat(257) } },
  { submission: { ...fixture().content.submission, idempotencyKey: 'bad\u0000key' } },
  { submission: { ...fixture().content.submission, intent: 'i'.repeat(2001) } },
  { submission: { ...fixture().content.submission, environment: 'e'.repeat(2001) } },
  { submission: { ...fixture().content.submission, github: { ...fixture().content.github, permissions: { ['p'.repeat(101)]: 'read' } } } },
  { submission: { ...fixture().content.submission, github: { ...fixture().content.github, permissions: { '': 'read' } } } },
])("retains strict expansion and submission constraints: %j", change => {
  expect(() => parseRequest({ ...fixture(), content: { ...fixture().content, ...change } })).toThrow();
});

it.each([-1, 0.5, Number.MAX_SAFE_INTEGER + 1, '0'])("rejects invalid resolution times: %j", resolvedAt => {
  expect(() => parseRequest({ ...fixture(), state: 'approved', resolvedAt })).toThrow();
});

it("rejects duplicate lists and enforces resolved state consistency", () => {
  expect(() => parseList({ requests: [fixture(), fixture()], nextCursor: null })).toThrow();
  expect(() => parseRequest({ ...fixture(), state: "approved" })).toThrow();
  expect(parseRequest({ ...fixture(), state: "approved", resolvedAt: 100 }).state).toBe("approved");
});

it("uses same-origin cookies and no-store on every request, and binds decisions to the displayed hash", async () => {
  const transport = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({ authenticated: true }))
    .mockResolvedValueOnce(Response.json({ requests: [fixture()], nextCursor: null }))
    .mockResolvedValueOnce(Response.json(fixture()))
    .mockResolvedValueOnce(new Response(null, { status: 409 }))
    .mockResolvedValueOnce(new Response(null, { status: 200 }));
  const api = createConsoleApi(transport);
  expect(await api.session()).toBe(true);
  await api.list("pending");
  await api.detail("request-1");
  expect(await api.decide("request-1", "approve", fixture().contentHash)).toBe("stale");
  await api.logout();
  for (const [url, options] of transport.mock.calls) {
    expect(url).toMatch(/^\/v1\/console\//);
    expect(options).toMatchObject({ credentials: "same-origin", cache: "no-store", redirect: "error" });
  }
  expect(transport.mock.calls[3]?.[1]).toMatchObject({ method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action: "approve", contentHash: fixture().contentHash }) });
});

it.each([
  { requests: [], nextCursor: undefined }, { requests: [], nextCursor: "bad.cursor" },
  { requests: [], nextCursor: "abc" }, { requests: [], nextCursor: null, extra: true },
  { requests: Array.from({ length: 101 }, (_, i) => ({ ...fixture(), content: { ...fixture().content, requestId: `id-${i}` } })), nextCursor: null },
])("rejects invalid or oversized list pages: %j", page => {
  expect(() => parseList(page)).toThrow();
});

it("reads explicit bounded pages and refuses a non-advancing cursor", async () => {
  const requests = Array.from({ length: 100 }, (_, i) => ({ ...fixture(), content: { ...fixture().content, requestId: `id-${i}` } }));
  const transport = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({ requests, nextCursor: "abc" }))
    .mockResolvedValueOnce(Response.json({ requests: [fixture()], nextCursor: null }))
    .mockResolvedValueOnce(Response.json({ requests, nextCursor: "abc" }));
  const api = createConsoleApi(transport);
  expect((await api.list("pending")).nextCursor).toBe("abc");
  expect((await api.list("pending", "abc")).requests).toHaveLength(1);
  expect(transport.mock.calls[1]?.[0]).toBe("/v1/console/requests?state=pending&cursor=abc");
  await expect(api.list("pending", "abc")).rejects.toThrow("Non-advancing cursor");
});

it("never retries failed or unknown decision results", async () => {
  const transport = vi.fn<typeof fetch>().mockRejectedValue(new Error("offline"));
  await expect(createConsoleApi(transport).decide("id", "reject", fixture().contentHash)).rejects.toThrow();
  expect(transport).toHaveBeenCalledTimes(1);
});

it("rejects fallback HTML, other request IDs, wrong list states and invalid sessions", async () => {
  const transport = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(new Response("<html>fallback</html>"))
    .mockResolvedValueOnce(Response.json(fixture()))
    .mockResolvedValueOnce(Response.json({ requests: [fixture()], nextCursor: null }))
    .mockResolvedValueOnce(Response.json({ authenticated: true, token: "unwanted" }))
    .mockResolvedValueOnce(new Response(null, { status: 401 }));
  const api = createConsoleApi(transport);
  await expect(api.detail("request-1")).rejects.toThrow();
  await expect(api.detail("other")).rejects.toThrow();
  await expect(api.list("resolved")).rejects.toThrow();
  await expect(api.session()).rejects.toThrow();
  expect(await api.session()).toBe(false);
});
