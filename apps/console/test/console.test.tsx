// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { Console } from "../src/Console.js";
import { ApiError, type ConsoleApi } from "../src/requests/api.js";
import { createAssertionsApi } from "../src/assertions/api.js";
import type { AuthorityApi, AuthorityState } from "../src/authority/index.js";
import { fixture } from "./fixtures.js";

const id = "A".repeat(43);
const cli = { label: "ssh-host", initiatorIp: null, initiatorCountry: null, createdAt: 100, expiresAt: 4102444800, sessionLifetimeSeconds: 3600, maxSessionHours: 24 };
const key = "mitomein.console.return-fragment";
const root = document.createElement("div");
let dispose = () => {};
beforeEach(() => {
  document.body.append(root);
  vi.stubGlobal("matchMedia", () => ({ matches: false, addEventListener() {}, removeEventListener() {} }));
});
afterEach(() => { dispose(); root.remove(); sessionStorage.clear(); vi.restoreAllMocks(); });
async function start(url: string, authenticated = true, read: AuthorityApi["read"] = vi.fn().mockResolvedValue({}),
  assertions: (path: string, method: string) => Response = () => new Response(null, { status: 404 })) {
  dispose();
  history.replaceState(null, "", url);
  const api: ConsoleApi = { session: vi.fn().mockResolvedValue(authenticated), logout: vi.fn().mockResolvedValue(undefined),
    list: vi.fn().mockResolvedValue({ requests: [], nextCursor: null }), detail: vi.fn().mockResolvedValue(fixture()),
    cliLogin: vi.fn().mockResolvedValue(cli), decide: vi.fn(), decideCliLogin: vi.fn() };
  const activity = { probe: async () => { await read(); }, home: vi.fn().mockResolvedValue({ now: 1, requests: [], tokens: { count: 0, uncertain: 0, nextExpiry: null } }), tokens: vi.fn().mockResolvedValue({ now: 1, tokens: [] }) };
  const assertionsApi = createAssertionsApi(async (input, init) => assertions(String(input).replace("/v1/console/assertions/", ""), init?.method ?? "GET"));
  dispose = render(() => <Console api={api} activity={activity} assertions={assertionsApi} authority={{ read, mutate: vi.fn(), permissions: vi.fn().mockResolvedValue([]) }} />, root);
  await vi.waitFor(() => expect(root.textContent).toMatch(/ssh-host|申請の確認|判断の履歴|承認待ちの申請|未ログイン|ポリシー|Permission Sets|Assertion/));
  return { ...api, activity };
}

it.each(["request", "cli-login"])("consumes %s once, never before authentication", async kind => {
  const fragment = `#${kind}=${id}`;
  const before = await start(`/${fragment}`, false);
  expect(before.detail).not.toHaveBeenCalled(); expect(before.cliLogin).not.toHaveBeenCalled();
  expect(root.querySelector("main a")?.getAttribute("href")).toBe("/v1/console/login");
  expect(location.hash).toBe(""); expect(sessionStorage.getItem(key)).toBe(fragment);
  const after = await start("/");
  expect(kind === "request" ? after.detail : after.cliLogin).toHaveBeenCalledWith(id);
  expect(sessionStorage.length).toBe(0);
  expect((await start("/")).activity.home).toHaveBeenCalledOnce();
});
it("preserves the CLI initial selection through login once and does not carry it to another login", async () => {
  const fragment = `#cli-login=${id}&session-ttl=24h`;
  const before = await start(`/${fragment}`, false);
  expect(before.cliLogin).not.toHaveBeenCalled();
  expect(sessionStorage.getItem(key)).toBe(fragment);
  await start("/");
  expect(root.querySelector("select")?.value).toBe("24");
  expect(sessionStorage.length).toBe(0);
  await start(`/#cli-login=${"B".repeat(43)}`);
  expect(root.querySelector("select")?.value).toBe("6");
  expect(root.textContent).not.toContain("CLI の希望");
});
it.each(["#request=bad", `#cli-login=${id}&extra`, "#request=%2F..", "#other=value", ...["0h", "25h", "01h", "1.5h", "24", "24h&session-ttl=1h", "24h&extra=1", "%32%34h"].map(value => `#cli-login=${id}&session-ttl=${value}`), `#request=${id}&session-ttl=24h`])("does not open malformed %s", async hash => {
  const api = await start(`/${hash}`);
  expect(api.activity.home).toHaveBeenCalledOnce(); expect(api.detail).not.toHaveBeenCalled(); expect(api.cliLogin).not.toHaveBeenCalled();
});
it("restores only a known page after login", async () => {
  await start("/requests/history?discard=1", false); await start("/");
  expect(location.pathname).toBe("/requests/history"); expect(root.querySelector("h1")?.textContent).toBe("判断の履歴");
  sessionStorage.setItem(key, "//external.invalid"); await start("/"); expect(location.pathname).toBe("/");
});
it("resolves explicit links before stale handoffs even when history replacement is blocked", async () => {
  sessionStorage.setItem(key, `#request=${id}`);
  const replace = history.replaceState.bind(history);
  vi.spyOn(history, "replaceState").mockImplementationOnce(replace).mockImplementation(() => { throw Error("sandbox"); });
  expect((await start(`/#cli-login=${id}`)).cliLogin).toHaveBeenCalledWith(id);
  expect(sessionStorage.length).toBe(0);
});
it("does not require storage to load a direct link", async () => {
  vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw Error("disabled"); });
  expect((await start(`/#request=${id}`)).detail).toHaveBeenCalledWith(id);
});
it.each([401, 403, 404, 503])("handles policy discovery failure %i without revealing controls", async status => {
  await start("/", true, vi.fn().mockRejectedValue(new ApiError(status)));
  expect(root.querySelector<HTMLAnchorElement>('a[href="/policies"]')?.hidden).toBe(true);
  await vi.waitFor(() => expect(root.querySelector("main")?.textContent).toContain(status === 401 ? "未ログイン" : "概要"));
});
const assertionNav = () => [...root.querySelectorAll<HTMLElement>('a[href^="/assertion-"]')].map(link => link.closest<HTMLElement>(".authority-navigation")!.hidden);
const offered = (path: string, method: string) => method === "HEAD" ? new Response(null) : path === "policies" ? Response.json({ now: 1, policies: [] })
  : Response.json({ now: 1, applications: [], ...(path.startsWith("applications/history") ? { next: null } : {}) });
it("offers the management of Assertions only where the Broker does", async () => {
  await start("/", true, undefined, offered);
  await vi.waitFor(() => expect(assertionNav()).toEqual([false, false, false]));
  root.querySelector<HTMLButtonElement>('[aria-label="ログアウト"]')!.click();
  await vi.waitFor(() => expect(assertionNav()).toEqual([true, true, true]));
  for (const status of [403, 404, 503]) {
    const probe = vi.fn(() => new Response(null, { status }));
    await start("/", true, undefined, probe);
    await vi.waitFor(() => expect(probe).toHaveBeenCalledOnce()); await Promise.resolve();
    expect(assertionNav()).toEqual([true, true, true]); expect(root.querySelector("h1")?.textContent).toBe("概要");
  }
  await start("/", true, undefined, () => new Response(null, { status: 401 }));
  await vi.waitFor(() => expect(root.textContent).toContain("未ログイン"));
});
it.each([["/assertion-policies", "Assertion の委譲規則"], ["/assertion-requests", "Assertion の承認待ち"], ["/assertion-requests/history", "Assertion の申請と判断の履歴"]])("opens %s directly, and shows no operation where the Broker offers none", async (path, heading) => {
  await start(path, false); expect(sessionStorage.getItem(key)).toBe(path);
  await start("/", true, undefined, offered);
  await vi.waitFor(() => expect(root.querySelector("h1")?.textContent).toBe(heading));
  expect(location.pathname).toBe(path); expect(root.querySelector(`a[href="${path}"]`)?.getAttribute("aria-current")).toBe("page");
  await start(path);
  await vi.waitFor(() => expect(root.querySelector("main")?.textContent).toContain("最新の状態を確認できません"));
  expect([...root.querySelectorAll("main button")].map(node => node.textContent)).toEqual(["再取得"]); expect(assertionNav()).toEqual([true, true, true]);
});
it("reviews the linked Assertion application once, after authentication, and never as a GitHub request", async () => {
  const fragment = `#assertion-request=${id}`, asked = vi.fn((_path: string, _method: string) => new Response(null, { status: 404 }));
  await start(`/${fragment}`, false, undefined, asked);
  expect(asked).not.toHaveBeenCalled(); expect(location.hash).toBe(""); expect(sessionStorage.getItem(key)).toBe(fragment);
  const api = await start("/", true, undefined, asked);
  await vi.waitFor(() => expect(asked).toHaveBeenCalledWith(`applications/${id}`, "GET"));
  expect(location.pathname).toBe("/assertion-requests"); expect(sessionStorage.length).toBe(0); expect(api.detail).not.toHaveBeenCalled();
  for (const bad of [`${fragment}&session-ttl=24h`, `${fragment}A`, "#assertion-request=bad", `${fragment}\n`]) {
    sessionStorage.setItem(key, bad); asked.mockClear();
    expect((await start("/", true, undefined, asked)).activity.home).toHaveBeenCalledOnce();
    expect(asked.mock.calls.map(([, method]) => method)).toEqual(["HEAD"]);
  }
});
it("opens a request from the home page without Navigation API", async () => {
  const api = await start("/");
  history.replaceState(null, "", `/#request=${id}`);
  window.dispatchEvent(new HashChangeEvent("hashchange"));
  await vi.waitFor(() => expect(api.detail).toHaveBeenCalledWith(id));
  expect(location.pathname).toBe("/requests");
  expect(location.hash).toBe("");
});
it.each([["/policies", "ポリシー"], ["/permission-sets", "Permission Sets"]])("restores direct management route %s after authentication", async (path, heading) => {
  await start(path!, false);
  expect(sessionStorage.getItem(key)).toBe(path);
  await start("/", true, vi.fn().mockResolvedValue({ now: 1700000000, humanId: "human", sets: [], policies: [], sessions: [], proposals: [] }));
  await vi.waitFor(() => expect(root.querySelector("h1")?.textContent).toBe(heading));
  expect(location.pathname).toBe(path);
  expect(root.querySelector(`a[href="${path}"]`)?.getAttribute("aria-current")).toBe("page");
});
it.each([true, false])("preserves inputs and ignores stale discovery (logout %s)", async logout => {
  const pending = Promise.withResolvers<AuthorityState>();
  const api = await start(`/#cli-login=${id}`, true, () => pending.promise);
  const input = root.querySelector("input")!; input.value = "ABCD-1234";
  if (logout) root.querySelector<HTMLButtonElement>('[aria-label="ログアウト"]')!.click();
  pending.resolve({} as AuthorityState);
  await vi.waitFor(() => expect(root.querySelector<HTMLAnchorElement>('a[href="/policies"]')?.hidden).toBe(logout));
  if (logout) { await vi.waitFor(() => expect(root.textContent).toContain("未ログイン")); expect(sessionStorage.length).toBe(0); }
  else { expect(root.querySelector("input")).toBe(input); expect(input.value).toBe("ABCD-1234"); }
  expect(api.cliLogin).toHaveBeenCalledOnce(); expect(api.list).not.toHaveBeenCalled();
});
