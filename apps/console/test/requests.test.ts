import { expect, it, vi } from "vitest";
import { createConsoleApi } from "../src/requests/api.js";
import { parseCliLogin, parseLocator } from "../src/requests/model.js";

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
