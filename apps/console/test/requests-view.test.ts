import { readFileSync, readdirSync } from "node:fs";
import { expect, it, vi } from "vitest";
import { ApiError, createConsoleApi, type ConsoleApi } from "../src/requests/api.js";
import { mountConsole } from "../src/requests/app.js";
import { createGithubApi } from "../src/github/api.js";
import { renderDetail } from "../src/requests/view.js";
import { mountShell } from "../src/shell.js";
import { fixture } from "./fixtures.js";

// Minimal DOM port: no HTML parser is available, so accidental markup sinks fail.
// These tests exercise controller ordering and text insertion, not browser layout.
class Node {
  children: Node[] = [];
  textContent = "";
  value = "";
  hidden = false;
  focus = vi.fn();
  private listeners: Record<string, ((event: { key?: string }) => void)[]> = {};
  constructor(readonly ownerDocument: Document, readonly tagName: string) {}
  appendChild(node: Node): Node { this.children.push(node); return node; }
  replaceChildren(...nodes: Node[]): void { this.children = nodes; }
  attributes: Record<string, string> = {};
  setAttribute(name: string, value: string): void { this.attributes[name] = value; }
  addEventListener(name: string, listener: (event: { key?: string }) => void): void { (this.listeners[name] ??= []).push(listener); }
  emit(name: string, event: { key?: string } = {}): void { for (const listener of this.listeners[name] ?? []) listener(event); }
  click(): void { this.emit("click"); }
  walk(): Node[] { return [this, ...this.children.flatMap(child => child.walk())]; }
  get text(): string { return [this.textContent, ...this.children.map(child => child.text)].join("\n"); }
  find(text: string): Node {
    const buttons = this.walk().filter(node => node.tagName === "button");
    const found = buttons.find(node => node.textContent === text || node.attributes["aria-label"] === text)
      ?? buttons.find(node => node.textContent.includes(text));
    if (!found) throw new Error(`Missing button: ${text}`);
    return found;
  }
}
function dom(hash = "", sessionStorage = new MapStorage()): { root: Node; document: Document } {
  const location = { hash, pathname: "/console", search: "?view=main" };
  const history = { replaceState: vi.fn(() => { location.hash = ""; }) };
  const document = { defaultView: { location, history, sessionStorage }, createElement: (tag: string) => new Node(document as unknown as Document, tag) };
  return { root: document.createElement("div"), document: document as unknown as Document };
}
class MapStorage {
  values = new Map<string, string>();
  getItem(key: string): string | null { return this.values.get(key) ?? null; }
  setItem(key: string, value: string): void { this.values.set(key, value); }
  removeItem(key: string): void { this.values.delete(key); }
}
const cliDetail = () => ({ label: "ssh-host", initiatorIp: "192.0.2.1", initiatorCountry: "JP", createdAt: 100, expiresAt: 9999999999, sessionLifetimeSeconds: 3600 });
async function settle(): Promise<void> { for (let i = 0; i < 30; i++) await Promise.resolve(); }
function api(): ConsoleApi {
  return { cliLogin: vi.fn().mockResolvedValue(cliDetail()), decideCliLogin: vi.fn().mockResolvedValue("approved"), session: vi.fn().mockResolvedValue(true), list: vi.fn().mockResolvedValue({ requests: [fixture()], nextCursor: null }), detail: vi.fn().mockResolvedValue(fixture()), decide: vi.fn().mockResolvedValue("saved"), logout: vi.fn().mockResolvedValue(undefined) };
}

it.each(["read", "decision"])("explains CLI login 403 on %s without requiring delegation setup or exposing broker details", async phase => {
  const { root } = dom(`#cli-login=${"A".repeat(43)}`); const client = api();
  if (phase === "read") vi.mocked(client.cliLogin).mockRejectedValueOnce(new ApiError(403));
  else vi.mocked(client.decideCliLogin).mockRejectedValue(new ApiError(403));
  await mountConsole(root as unknown as HTMLElement, client).start();
  if (phase === "decision") {
    root.walk().find(node => node.tagName === "input")!.value = "ABCD-1234";
    root.find("CLI ログインを承認").click(); await settle();
  }
  expect(root.text).toContain("このインスタンスに登録した本人");
  expect(root.text).not.toContain("委譲権限");
  expect(root.text).not.toContain("最新の状態を確認できません");
  root.find("CLI ログインを再取得").click(); await settle();
  expect(client.cliLogin).toHaveBeenCalledTimes(2);
  expect(client.decideCliLogin).toHaveBeenCalledTimes(phase === "decision" ? 1 : 0);
});

it.each([
  { expectedUserId: null, linked: null },
  { expectedUserId: 123, linked: null },
  { expectedUserId: 123, linked: { userId: 123, login: '<img src=x onerror="alert(1)">', linkedAt: 1700000000 } },
])("shows GitHub identity and follows only the POST response URL: %j", async identity => {
  const { root } = dom();
  const authorizeUrl = "https://github.com/login/oauth/authorize?client_id=test&state=opaque";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(identity))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [] })).mockResolvedValueOnce(Response.json({ authorizeUrl }));
  const navigate = vi.fn();
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate }).start();
  expect(transport).not.toHaveBeenCalled();
  root.find("外部連携").click(); await settle();
  expect(root.text).toContain(identity.linked === null ? "未連携" : "連携済み");
  expect(root.text).not.toContain("期待 ID");
  if (identity.linked === null) {
    const article = root.children.find(child => child.tagName === "article" && child.children[0]?.text === "GitHub")!;
    expect(article.text.split("\n").filter(Boolean)).toEqual(["GitHub", "未連携", "連携"]);
  }
  if (identity.linked !== null) {
    expect(root.text).toContain(identity.linked.login);
    expect(root.text).toContain("連携日時");
    expect(root.text).toContain("UTC");
  }
  if (identity.linked === null) expect(() => root.find("解除")).toThrow();
  else expect(root.find("解除").textContent).toBe("解除");
  expect(navigate).not.toHaveBeenCalled();
  const link = root.find("連携");
  link.click(); link.click(); await settle();
  expect(transport).toHaveBeenCalledTimes(3);
  expect(transport).toHaveBeenNthCalledWith(1, "/v1/console/github", expect.objectContaining({ method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error" }));
  expect(transport).toHaveBeenNthCalledWith(3, "/v1/console/github/link", expect.objectContaining({ method: "POST", body: "{}", headers: { Accept: "application/json", "Content-Type": "application/json" } }));
  expect(navigate).toHaveBeenCalledExactlyOnceWith(authorizeUrl);
});

it("shows GitHub fetch failure without response details, and refetches without POST retries", async () => {
  const { root } = dom();
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(new Response("private upstream message", { status: 503 }))
    .mockResolvedValueOnce(Response.json({ expectedUserId: 123, linked: null }))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [] }))
    .mockRejectedValueOnce(new Error("private transport error"))
    .mockResolvedValueOnce(Response.json({ expectedUserId: 123, linked: null }))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [] }));
  const navigate = vi.fn();
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate }).start();
  root.find("外部連携").click(); await settle();
  expect(root.text).toContain("取得失敗");
  expect(root.text).not.toContain("private");
  root.find("再取得").click(); await settle();
  root.find("連携").click(); await settle();
  expect(root.text).toContain("取得失敗");
  expect(root.text).not.toContain("private");
  root.find("再取得").click(); await settle();
  expect(transport.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
  expect(navigate).not.toHaveBeenCalled();
});

it("ignores retained GitHub buttons and late link responses after navigation", async () => {
  const { root } = dom();
  let resolve!: (value: Response) => void;
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json({ expectedUserId: 123, linked: null }))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [] }))
    .mockImplementationOnce(() => new Promise<Response>(done => { resolve = done; }));
  const navigate = vi.fn();
  const app = mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate });
  await app.start();
  root.find("外部連携").click(); await settle();
  const link = root.find("連携");
  link.click(); await settle();
  await app.start();
  resolve(Response.json({ authorizeUrl: "https://github.com/login/oauth/authorize?state=test" }));
  await settle(); link.click();
  expect(navigate).not.toHaveBeenCalled();
  expect(transport).toHaveBeenCalledTimes(3);
});

it("discards GitHub identity on expired sessions", async () => {
  const { root } = dom();
  const transport = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 401 }));
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport) }).start();
  root.find("外部連携").click(); await settle();
  expect(root.text).toContain("未ログイン");
  expect(() => root.find("連携")).toThrow();
});

const githubLinkedIdentity = { expectedUserId: 123, linked: { userId: 123, login: "octocat", linkedAt: 1700000000 } };
const githubOrganization = { installationId: 77, accountId: 88, accountLogin: '<img src=x onerror="alert(1)">', suspended: false, removed: false, binding: null };
const githubBinding = { id: "b".repeat(43), boundAt: 1700000000 };
function organizationArticle(root: Node): Node {
  const article = root.children.find(child => child.tagName === "article" && child.children[0]?.text === "組織");
  if (!article) throw new Error("Missing organizations");
  return article;
}
it.each([
  { linked: true, suspended: false, removed: false, bound: false, canBind: true },
  { linked: false, suspended: false, removed: false, bound: false, canBind: false },
  { linked: true, suspended: true, removed: false, bound: false, canBind: false },
  { linked: true, suspended: false, removed: true, bound: false, canBind: false },
  { linked: true, suspended: false, removed: false, bound: true, canBind: false },
  { linked: false, suspended: true, removed: true, bound: true, canBind: false },
])("renders organization states and only eligible binding actions without explanations: %j", async state => {
  const { root } = dom();
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(state.linked ? githubLinkedIdentity : { expectedUserId: 123, linked: null }))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...githubOrganization, suspended: state.suspended, removed: state.removed, binding: state.bound ? githubBinding : null }] }));
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport) }).start();
  root.find("外部連携").click(); await settle();
  const article = organizationArticle(root);
  expect(article.text).toContain("組織を連携");
  expect(article.text.includes(githubOrganization.accountLogin)).toBe(state.bound);
  article.find("組織を連携").click();
  const expected = ["組織"];
  if (state.bound || state.canBind) {
    expected.push(githubOrganization.accountLogin, "識別情報", "組織 ID", "88", "Installation ID", "77");
    if (state.suspended) expected.push("停止");
    if (state.removed) expected.push("削除済み");
    if (state.bound) expected.push("連携済み", "解除");
    if (state.canBind) expected.push("連携");
  }
  expected.push("閉じる");
  expect(article.text.split("\n").filter(Boolean)).toEqual(expected);
  if (!state.canBind) expect(() => article.find("連携")).toThrow();
  expect(() => article.find("インストール")).toThrow();
});
it("uses the installation URL rather than Setup URL query parameters", async () => {
  const { root, document } = dom();
  document.defaultView!.location.search = "?installation_id=999";
  const installUrl = "https://github.com/apps/mitomein/installations/new";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json({ installUrl, installations: [] }));
  const navigate = vi.fn();
  const app = mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate });
  await app.start(); root.find("外部連携").click(); await settle();
  organizationArticle(root).find("組織を連携").click();
  const install = root.find("インストール");
  install.click(); install.click();
  expect(navigate).toHaveBeenCalledExactlyOnceWith(installUrl);
  expect(transport).toHaveBeenCalledTimes(2);
  await app.start(); install.click();
  expect(navigate).toHaveBeenCalledTimes(1);
});
it.each(["bind", "unbind"] as const)("starts %s once and ignores late responses after navigation", async action => {
  const { root } = dom();
  let resolve!: (value: Response) => void;
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...githubOrganization, binding: action === "unbind" ? githubBinding : null }] }))
    .mockImplementationOnce(() => new Promise<Response>(done => { resolve = done; }));
  const navigate = vi.fn();
  const app = mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate });
  await app.start(); root.find("外部連携").click(); await settle();
  if (action === "bind") organizationArticle(root).find("組織を連携").click();
  const bind = organizationArticle(root).find(action === "bind" ? "連携" : "解除");
  bind.click(); bind.click(); await settle();
  expect(transport).toHaveBeenNthCalledWith(3, action === "bind" ? "/v1/console/github/bindings" : "/v1/console/github/bindings/unbind",
    expect.objectContaining({ body: JSON.stringify(action === "bind" ? { installationId: 77 } : { bindingId: githubBinding.id }) }));
  await app.start();
  resolve(action === "bind" ? Response.json({ authorizeUrl: "https://github.com/login/oauth/authorize?state=opaque" }) : new Response(null, { status: 204 }));
  await settle(); bind.click();
  expect(navigate).not.toHaveBeenCalled();
  expect(transport).toHaveBeenCalledTimes(3);
});
it("navigates to the binding authorization URL", async () => {
  const { root } = dom();
  const authorizeUrl = "https://github.com/login/oauth/authorize?state=binding";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [githubOrganization] }))
    .mockResolvedValueOnce(Response.json({ authorizeUrl }));
  const navigate = vi.fn();
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate }).start();
  root.find("外部連携").click(); await settle();
  organizationArticle(root).find("組織を連携").click();
  organizationArticle(root).find("連携").click(); await settle();
  expect(navigate).toHaveBeenCalledExactlyOnceWith(authorizeUrl);
});
it("unbinds once without navigation, hides the organization after refresh and offers rebinding only in candidates", async () => {
  const { root } = dom();
  const bound = { installUrl: null, installations: [{ ...githubOrganization, binding: githubBinding }] };
  const unbound = { installUrl: null, installations: [githubOrganization] };
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json(bound)).mockResolvedValueOnce(new Response(null, { status: 204 }))
    .mockResolvedValueOnce(Response.json(githubLinkedIdentity)).mockResolvedValueOnce(Response.json(unbound))
    .mockResolvedValueOnce(Response.json(githubLinkedIdentity)).mockResolvedValueOnce(Response.json(unbound))
    .mockResolvedValueOnce(Response.json({ authorizeUrl: "https://github.com/login/oauth/authorize?state=rebind" }));
  const navigate = vi.fn();
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate }).start();
  root.find("外部連携").click(); await settle();
  const unbind = organizationArticle(root).find("解除"); unbind.click(); unbind.click(); await settle();
  expect(transport).toHaveBeenNthCalledWith(3, "/v1/console/github/bindings/unbind", expect.objectContaining({ body: JSON.stringify({ bindingId: githubBinding.id }) }));
  expect(transport).toHaveBeenCalledTimes(5);
  expect(navigate).not.toHaveBeenCalled();
  expect(root.text).not.toContain(githubOrganization.accountLogin);
  unbind.click(); expect(transport).toHaveBeenCalledTimes(5);
  root.find("外部連携").click(); await settle();
  expect(root.text).not.toContain(githubOrganization.accountLogin);
  organizationArticle(root).find("組織を連携").click();
  expect(root.text).toContain(githubOrganization.accountLogin);
  organizationArticle(root).find("連携").click(); await settle();
  expect(transport).toHaveBeenNthCalledWith(8, "/v1/console/github/bindings", expect.objectContaining({ body: JSON.stringify({ installationId: 77 }) }));
  expect(navigate).toHaveBeenCalledExactlyOnceWith("https://github.com/login/oauth/authorize?state=rebind");
});
it.each(["bind", "unbind"] as const)("discards organizations on %s conflicts without automatic mutation retries", async action => {
  const { root } = dom();
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...githubOrganization, binding: action === "unbind" ? githubBinding : null }] }))
    .mockResolvedValueOnce(new Response("private upstream detail", { status: 409 }));
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport) }).start();
  root.find("外部連携").click(); await settle();
  if (action === "bind") organizationArticle(root).find("組織を連携").click();
  organizationArticle(root).find(action === "bind" ? "連携" : "解除").click(); await settle();
  expect(root.text).toContain("取得失敗");
  expect(root.text).not.toContain(githubOrganization.accountLogin);
  expect(root.text).not.toContain("private");
  expect(transport).toHaveBeenCalledTimes(3);
});

it("unlinks identity once, refetches status and retains organization bindings without explanations", async () => {
  const { root } = dom();
  const unlinked = { expectedUserId: 123, linked: null };
  const installations = { installUrl: null, installations: [{ ...githubOrganization, binding: githubBinding }] };
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json(installations)).mockResolvedValueOnce(Response.json(unlinked))
    .mockResolvedValueOnce(Response.json(unlinked)).mockResolvedValueOnce(Response.json(installations))
    .mockResolvedValueOnce(Response.json(unlinked)).mockResolvedValueOnce(Response.json(installations));
  const navigate = vi.fn();
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport), navigate }).start();
  root.find("外部連携").click(); await settle();
  const identity = root.children.find(child => child.tagName === "article")!;
  expect(identity.children.filter(child => child.tagName === "p").map(child => child.text)).toEqual(["連携済み"]);
  const unlink = identity.find("解除");
  unlink.click(); unlink.click(); await settle();
  expect(transport).toHaveBeenNthCalledWith(3, "/v1/console/github/unlink", expect.objectContaining({
    method: "POST", body: "{}", credentials: "same-origin", cache: "no-store", redirect: "error",
  }));
  expect(transport).toHaveBeenCalledTimes(5);
  expect(root.text).toContain("未連携");
  expect(() => root.children.find(child => child.tagName === "article")!.find("解除")).toThrow();
  expect(organizationArticle(root).text).toContain("連携済み");
  expect(navigate).not.toHaveBeenCalled();
  unlink.click(); expect(transport).toHaveBeenCalledTimes(5);
  expect(root.children.find(child => child.tagName === "article")!.text.split("\n").filter(Boolean)).toEqual(["GitHub", "未連携", "連携"]);
  root.find("外部連携").click(); await settle();
  expect(root.children.find(child => child.tagName === "article")!.text.split("\n").filter(Boolean)).toEqual(["GitHub", "未連携", "連携"]);
  expect(root.text).not.toContain("期待 ID");
  expect(root.text).not.toContain("octocat");
});

it("ignores late identity unlink responses and retained buttons after navigation", async () => {
  const { root } = dom();
  let resolve!: (response: Response) => void;
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [] }))
    .mockImplementationOnce(() => new Promise<Response>(done => { resolve = done; }));
  const app = mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport) });
  await app.start(); root.find("外部連携").click(); await settle();
  const unlink = root.find("解除"); unlink.click(); await settle();
  await app.start();
  resolve(Response.json({ expectedUserId: 123, linked: null })); await settle(); unlink.click();
  expect(transport).toHaveBeenCalledTimes(3);
  expect(root.text).toContain("承認待ちの申請");
});

it.each([401, 409, 503])("does not retry identity unlink after %s and clears stale state", async status => {
  const { root } = dom();
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [] }))
    .mockResolvedValueOnce(new Response("private detail", { status }));
  await mountConsole(root as unknown as HTMLElement, api(), { githubApi: createGithubApi(transport) }).start();
  root.find("外部連携").click(); await settle();
  const unlink = root.find("解除"); unlink.click(); await settle(); unlink.click();
  expect(transport).toHaveBeenCalledTimes(3);
  expect(root.text).toContain(status === 401 ? "未ログイン" : "取得失敗");
  expect(root.text).not.toContain("private detail");
  expect(() => root.find("解除")).toThrow();
});

it("separates verified authority, self reports, impacts and all three deadlines using text nodes", () => {
  const { document } = dom();
  const request = fixture();
  const payload = '<img src=x onerror="alert(1)">';
  request.content.intent = payload;
  const article = renderDetail(document, request) as unknown as Node;
  expect(article.text).toContain(payload);
  for (const label of ["Broker が確認した主体", "Workload の自己申告（未検証）", "Broker が確認した対象・実効権限", "承認期限", "Grant 期限", "取得後のトークン自体の最長有効期間", "3600 秒", "Deploy Key", "トークン失効後も続き得ます"]) expect(article.text).toContain(label);
  expect(article.children.some(child => child.tagName === "img")).toBe(false);
  expect(article.text).toContain("github:repository:30");
  expect(article.text).toContain("github:workflows:write");
  expect(article.text).not.toContain("retry-key-not-for-display");
  expect(article.text).not.toContain("[object Object]");
  expect(article.text).toContain("発行済みトークンの早期失効保証なし");
  expect(article.text).toContain("利用先の鍵やアクセス権は残存し得る");
});

it("opens a valid fragment only after authentication and fetches the approval target from Broker", async () => {
  const id = "A".repeat(43);
  const { root } = dom(`#request=${id}`);
  const broker = api();
  vi.mocked(broker.detail).mockResolvedValue({ ...fixture(), content: { ...fixture().content, requestId: id } });
  await mountConsole(root as unknown as HTMLElement, broker).start();
  expect(broker.detail).toHaveBeenCalledExactlyOnceWith(id);
  expect(broker.list).not.toHaveBeenCalled();
  expect(root.text).toContain("human-1");
  root.find("この内容を承認").click(); await settle();
  expect(broker.decide).toHaveBeenCalledExactlyOnceWith(id, "approve", fixture().contentHash);
});

it.each(["#request=", "#request=short", `#request=${"A".repeat(42)}`, `#request=${"A".repeat(44)}`,
  `#request=${"A".repeat(42)}%`, `#request=${"A".repeat(43)}\n`, `#request=${"A".repeat(43)}&extra=true`, "#request=%2F..", "#other=value"])("ignores invalid fragments and shows the pending list: %s", async hash => {
  const { root } = dom(hash);
  const broker = api();
  await mountConsole(root as unknown as HTMLElement, broker).start();
  expect(broker.list).toHaveBeenCalledExactlyOnceWith("pending");
  expect(broker.detail).not.toHaveBeenCalled();
  expect(root.text).toContain("Workflow を更新する");
  expect(root.text).not.toContain("request-1");
});

it("does not fetch a fragment target while unauthenticated or display a failed target", async () => {
  const { root } = dom(`#request=${"A".repeat(43)}`);
  const broker = api();
  vi.mocked(broker.session).mockResolvedValue(false);
  const app = mountConsole(root as unknown as HTMLElement, broker);
  await app.start();
  expect(broker.detail).not.toHaveBeenCalled();
  expect(root.text).toContain("未ログイン");
  vi.mocked(broker.session).mockResolvedValue(true);
  vi.mocked(broker.detail).mockRejectedValue(new Error("not found"));
  await app.start();
  expect(root.text).not.toContain("human-1");
  expect(() => root.find("この内容を承認")).toThrow();
});

it("refetches on 409, uses only the displayed hash and ignores double-clicks", async () => {
  const { root } = dom();
  const broker = api();
  vi.mocked(broker.decide).mockResolvedValue("stale");
  const app = mountConsole(root as unknown as HTMLElement, broker);
  await app.start();
  root.find("Workflow を更新する").click(); await settle();
  expect(root.text).not.toContain("この申請全体について判断します");
  expect(root.text).not.toContain("最新の申請を取得しました");
  expect(root.children.some(child => child.tagName === "p" && child.text === "")).toBe(false);
  const approve = root.find("この内容を承認");
  approve.click(); approve.click(); await settle();
  expect(broker.decide).toHaveBeenCalledExactlyOnceWith("request-1", "approve", fixture().contentHash);
  expect(broker.detail).toHaveBeenCalledTimes(2);
  expect(root.text).toContain("申請の状態が変わりました");
});

it("removes the old approval target after a lost response, without retrying on recovery", async () => {
  const { root } = dom();
  const broker = api();
  vi.mocked(broker.decide).mockRejectedValue(new Error("lost"));
  await mountConsole(root as unknown as HTMLElement, broker).start();
  root.find("Workflow を更新する").click(); await settle();
  const approve = root.find("この内容を承認");
  approve.click(); await settle();
  expect(root.text).toContain("最新の状態を確認できません");
  expect(() => root.find("この内容を承認")).toThrow();
  approve.click();
  root.find("最新の一覧を取得").click(); await settle();
  expect(broker.decide).toHaveBeenCalledTimes(1);
});

it("ignores late responses and detached approval buttons after explicit logout", async () => {
  const { root } = dom();
  const broker = api();
  const app = mountConsole(root as unknown as HTMLElement, broker);
  await app.start(); root.find("Workflow を更新する").click(); await settle();
  const approve = root.find("この内容を承認");
  root.find("ログアウト").click(); await settle(); approve.click();
  expect(broker.decide).not.toHaveBeenCalled();
  expect(root.text).not.toContain("human-1");
  let resolve!: (value: ReturnType<typeof fixture>) => void;
  vi.mocked(broker.detail).mockImplementation(() => new Promise(done => { resolve = done; }));
  await app.start(); root.find("Workflow を更新する").click();
  await app.start(); root.find("ログアウト").click(); await settle();
  resolve(fixture()); await settle();
  expect(root.text).not.toContain("human-1");
});

it("does not offer decisions for resolved or locally expired requests", async () => {
  for (const request of [{ ...fixture(), state: "rejected" as const, resolvedAt: 123 }, { ...fixture(), content: { ...fixture().content, approvalExpiresAt: 1 } }]) {
    const { root } = dom();
    const broker = api(); vi.mocked(broker.detail).mockResolvedValue(request);
    await mountConsole(root as unknown as HTMLElement, broker).start();
    root.find("Workflow を更新する").click(); await settle();
    expect(() => root.find("この内容を承認")).toThrow();
  }
});

it("loads history separately and clears authority when logged out", async () => {
  const { root } = dom();
  const broker = api();
  await mountConsole(root as unknown as HTMLElement, broker).start();
  root.find("判断の履歴").click(); await settle();
  expect(broker.list).toHaveBeenLastCalledWith("resolved");
  root.find("ログアウト").click(); await settle();
  expect(broker.logout).toHaveBeenCalledTimes(1);
  expect(root.text).toContain("未ログイン");
  expect(root.text).not.toContain("request-1");
});

it("offers the next page without retaining old approval targets and can restart from the newest page", async () => {
  const { root } = dom();
  const broker = api();
  vi.mocked(broker.list)
    .mockResolvedValueOnce({ requests: [fixture()], nextCursor: "next-cursor" })
    .mockResolvedValueOnce({ requests: [{ ...fixture(), content: { ...fixture().content, requestId: "older-request", intent: "古い申請の目的" } }], nextCursor: null })
    .mockResolvedValueOnce({ requests: [fixture()], nextCursor: null });
  await mountConsole(root as unknown as HTMLElement, broker).start();
  const oldNext = root.find("次のページ");
  oldNext.click(); await settle();
  expect(broker.list).toHaveBeenLastCalledWith("pending", "next-cursor");
  expect(root.text).toContain("古い申請の目的");
  expect(root.text).not.toContain("Workflow を更新する");
  expect(() => root.find("次のページ")).toThrow();
  oldNext.click();
  expect(broker.list).toHaveBeenCalledTimes(2);
  root.find("承認待ち").click(); await settle();
  expect(broker.list).toHaveBeenLastCalledWith("pending");
  expect(root.text).toContain("Workflow を更新する");
});

it("reads the final result after a successful decision without resending it", async () => {
  const { root } = dom();
  const broker = api();
  vi.mocked(broker.detail).mockResolvedValueOnce(fixture()).mockResolvedValueOnce({ ...fixture(), state: "approved", resolvedAt: 123 });
  await mountConsole(root as unknown as HTMLElement, broker).start();
  root.find("Workflow を更新する").click(); await settle();
  root.find("この内容を承認").click(); await settle();
  expect(root.text).toContain("承認済み");
  expect(broker.detail).toHaveBeenCalledTimes(2);
  expect(broker.decide).toHaveBeenCalledTimes(1);
  expect(() => root.find("この内容を承認")).toThrow();
});

it("never displays malformed detail responses or their action buttons", async () => {
  const { root } = dom();
  const transport = vi.fn<typeof fetch>()
    .mockResolvedValueOnce(Response.json({ authenticated: true }))
    .mockResolvedValueOnce(Response.json({ requests: [fixture()], nextCursor: null }))
    .mockResolvedValueOnce(Response.json({ ...fixture(), contentHash: null }));
  await mountConsole(root as unknown as HTMLElement, createConsoleApi(transport)).start();
  root.find("Workflow を更新する").click(); await settle();
  expect(root.text).not.toContain("human-1");
  expect(() => root.find("この内容を承認")).toThrow();
});

it.each<{ state: unknown }>([
  { state: ["approved"] }, { state: [["approved"]] }, { state: ["pending"] },
  { state: null }, { state: 123 }, { state: {} }, { state: { toString: "approved" } },
])("hides details and decisions for non-string response states: %j", async ({ state }) => {
  for (const resolvedAt of [null, 123]) {
    const { root } = dom();
    const transport = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ authenticated: true }))
      .mockResolvedValueOnce(Response.json({ requests: [fixture()], nextCursor: null }))
      .mockResolvedValueOnce(Response.json({ ...fixture(), state, resolvedAt }));
    await mountConsole(root as unknown as HTMLElement, createConsoleApi(transport)).start();
    root.find("Workflow を更新する").click(); await settle();
    expect(root.text).toContain("最新の状態を確認できません");
    expect(root.text).not.toContain("human-1");
    expect(root.children.some(child => child.tagName === "article")).toBe(false);
    expect(() => root.find("この内容を承認")).toThrow();
    expect(() => root.find("拒否")).toThrow();
  }
});

it.each(["request", "cli-login"])("restores a %s locator once after login, storing no approval content", async kind => {
  const store = new MapStorage();
  const id = "B".repeat(43);
  const before = dom(`#${kind}=${id}`, store);
  const broker = api();
  vi.mocked(broker.session).mockResolvedValue(false);
  await mountConsole(before.root as unknown as HTMLElement, broker).start();
  expect([...store.values.values()]).toEqual([`#${kind}=${id}`]);
  expect(broker.cliLogin).not.toHaveBeenCalled();
  expect(broker.detail).not.toHaveBeenCalled();
  const after = dom("", store);
  vi.mocked(broker.session).mockResolvedValue(true);
  const app = mountConsole(after.root as unknown as HTMLElement, broker);
  await app.start();
  expect(kind === "request" ? broker.detail : broker.cliLogin).toHaveBeenCalledExactlyOnceWith(id);
  expect(store.values.size).toBe(0);
  await app.start();
  expect(broker.list).toHaveBeenCalledExactlyOnceWith("pending");
});

it.each(["#cli-login=", "#cli-login=short", `#cli-login=${"A".repeat(44)}`, `#cli-login=${"A".repeat(43)}\n`, `#cli-login=${"A".repeat(43)}&extra=true`, "#cli-login=%2F.."]) ("ignores invalid CLI fragments: %s", async hash => {
  const { root } = dom(hash);
  const broker = api();
  await mountConsole(root as unknown as HTMLElement, broker).start();
  expect(broker.cliLogin).not.toHaveBeenCalled();
  expect(broker.list).toHaveBeenCalledExactlyOnceWith("pending");
});

it("renders only Broker CLI details, sends the normalized code once and shows final approval", async () => {
  const id = "A".repeat(43);
  const { root } = dom(`#cli-login=${id}`);
  const broker = api();
  const app = mountConsole(root as unknown as HTMLElement, broker);
  await app.start();
  expect(root.text).toContain("ssh-host");
  expect(root.text).toContain("自己申告・未検証");
  expect(root.text).toContain("192.0.2.1");
  expect(root.text).toContain("3600 秒");
  expect(root.text).toContain("Workload Session の有効期間");
  expect(root.text).toContain("JP");
  expect(root.text).toContain("開始時刻");
  expect(root.text).toContain("ログイン手続きの期限");
  expect(root.text).not.toContain("承認しないでください");
  expect(root.text).not.toContain("追加の確認なし");
  expect(root.text).not.toContain("端末の同じアカウントで動くプロセス");
  expect(root.text).not.toContain(id);
  const article = root.children.find(child => child.tagName === "article")!;
  const label = article.children.find(child => child.tagName === "label")!;
  expect(label.textContent).toBe("CLI 確認コード");
  const input = label.children[0]!;
  const approve = root.find("CLI ログインを承認");
  approve.click(); await settle();
  expect(broker.decideCliLogin).not.toHaveBeenCalled();
  expect(root.text).toContain("確認コードが不正です（8 文字）");
  expect(input.attributes.autocapitalize).toBe("characters");
  input.value = " abcd-1234 ";
  vi.mocked(broker.cliLogin).mockRejectedValue(new ApiError(404));
  approve.click(); approve.click(); await settle();
  expect(broker.decideCliLogin).toHaveBeenCalledExactlyOnceWith(id, { decision: "approve", confirmationCode: "ABCD-1234" });
  expect(broker.cliLogin).toHaveBeenCalledTimes(1);
  expect(input.value).toBe("");
  expect(root.children[0]!.text).toBe("CLI ログインを承認しました。");
  expect(root.text).not.toContain("利用できません");
  expect(() => root.find("CLI ログインを承認")).toThrow();
  expect(() => root.find("CLI ログインを拒否")).toThrow();
  root.find("承認待ち");
});

it("denies without a code and removes detached CLI targets on logout", async () => {
  const id = "A".repeat(43);
  const { root } = dom(`#cli-login=${id}`);
  const broker = api();
  const app = mountConsole(root as unknown as HTMLElement, broker);
  await app.start();
  const oldApprove = root.find("CLI ログインを承認");
  vi.mocked(broker.decideCliLogin).mockResolvedValue("denied");
  root.find("CLI ログインを拒否").click(); await settle();
  expect(broker.decideCliLogin).toHaveBeenCalledExactlyOnceWith(id, { decision: "deny" });
  expect(root.children[0]!.text).toBe("CLI ログインを拒否しました。");
  expect(broker.cliLogin).toHaveBeenCalledTimes(1);
  expect(() => root.find("CLI ログインを承認")).toThrow();
  expect(() => root.find("CLI ログインを拒否")).toThrow();
  root.find("承認待ち");
  oldApprove.click();
  root.find("ログアウト").click(); await settle();
  expect(root.text).not.toContain("ssh-host");
  expect(broker.decideCliLogin).toHaveBeenCalledTimes(1);
});

it.each(["incorrect", "stale"] as const)("refetches CLI details after %s without resending", async result => {
  const { root } = dom(`#cli-login=${"A".repeat(43)}`);
  const broker = api();
  vi.mocked(broker.decideCliLogin).mockResolvedValue(result);
  await mountConsole(root as unknown as HTMLElement, broker).start();
  root.find("CLI ログインを拒否").click(); await settle();
  expect(broker.cliLogin).toHaveBeenCalledTimes(2);
  expect(broker.decideCliLogin).toHaveBeenCalledTimes(1);
  expect(root.text).toContain(result === "incorrect" ? "確認コードが一致しません" : "別の判断が先に確定しました");
});

it("does not resend a CLI decision after a lost response", async () => {
  const { root } = dom(`#cli-login=${"A".repeat(43)}`);
  const broker = api();
  vi.mocked(broker.decideCliLogin).mockRejectedValue(new Error("lost"));
  await mountConsole(root as unknown as HTMLElement, broker).start();
  const deny = root.find("CLI ログインを拒否");
  deny.click(); await settle(); deny.click();
  expect(broker.decideCliLogin).toHaveBeenCalledTimes(1);
  expect(root.text).toContain("最新の状態を確認できません");
  expect(root.text).not.toContain("ssh-host");
});

it.each(["request", "cli-login"])("does not re-save a consumed %s handoff after navigating to the list and logging out", async kind => {
  const store = new MapStorage();
  store.setItem("mitomein.console.return-fragment", `#${kind}=${"C".repeat(43)}`);
  const { root } = dom("", store);
  const broker = api();
  const app = mountConsole(root as unknown as HTMLElement, broker);
  await app.start();
  expect(store.values.size).toBe(0);
  root.find("承認待ち").click(); await settle();
  root.find("ログアウト").click(); await settle();
  expect(store.values.size).toBe(0);
  vi.mocked(broker.list).mockClear();
  await app.start();
  expect(broker.list).toHaveBeenCalledExactlyOnceWith("pending");
  expect(kind === "request" ? broker.detail : broker.cliLogin).toHaveBeenCalledTimes(1);
});

it("does not save an authenticated fragment visit on deliberate logout", async () => {
  const store = new MapStorage();
  const { root } = dom(`#cli-login=${"C".repeat(43)}`, store);
  const broker = api();
  await mountConsole(root as unknown as HTMLElement, broker).start();
  root.find("ログアウト").click(); await settle();
  expect(store.values.size).toBe(0);
});

it("preserves only the current CLI target if the session expires while opening it", async () => {
  const store = new MapStorage();
  const id = "C".repeat(43);
  const { root } = dom(`#cli-login=${id}`, store);
  const broker = api();
  vi.mocked(broker.cliLogin).mockRejectedValue(new ApiError(401));
  await mountConsole(root as unknown as HTMLElement, broker).start();
  expect([...store.values.values()]).toEqual([`#cli-login=${id}`]);
  expect(root.text).toContain("未ログイン");
});

it.each(["incorrect", "stale"] as const)("shows the unavailable message when %s is followed by a 404", async result => {
  const { root } = dom(`#cli-login=${"C".repeat(43)}`);
  const broker = api();
  vi.mocked(broker.cliLogin).mockResolvedValueOnce(cliDetail()).mockRejectedValueOnce(new ApiError(404));
  vi.mocked(broker.decideCliLogin).mockResolvedValue(result);
  await mountConsole(root as unknown as HTMLElement, broker).start();
  root.find("CLI ログインを拒否").click(); await settle();
  expect(root.text).toContain("このログイン手続きは利用できません");
  expect(root.text).toContain(result === "incorrect" ? "確認コードが一致しません" : "別の判断が先に確定しました");
  expect(root.text).not.toContain("誤入力が 5 回");
  expect(() => root.find("CLI ログインを承認")).toThrow();
});

it("shows unavailable CLI targets without displaying the fragment", async () => {
  const id = "C".repeat(43);
  const { root } = dom(`#cli-login=${id}`);
  const broker = api();
  vi.mocked(broker.cliLogin).mockRejectedValue(new ApiError(404));
  await mountConsole(root as unknown as HTMLElement, broker).start();
  expect(root.text).toContain("このログイン手続きは利用できません");
  expect(root.text).not.toContain(id);
  expect(() => root.find("CLI ログインを承認")).toThrow();
});

it("does not offer decisions for locally expired CLI targets", async () => {
  const { root } = dom(`#cli-login=${"C".repeat(43)}`);
  const broker = api();
  vi.mocked(broker.cliLogin).mockResolvedValue({ ...cliDetail(), expiresAt: 200 });
  await mountConsole(root as unknown as HTMLElement, broker).start();
  expect(root.text).toContain("ログイン手続きの期限切れ");
  expect(() => root.find("CLI ログインを承認")).toThrow();
  expect(() => root.find("CLI ログインを拒否")).toThrow();
});

it.each([
  [" abcd efgh ", "ABCD-EFGH"], ["ABCD-EFGO", "ABCD-EFG0"], ["abcdefgl", "ABCD-EFG1"],
  ["abcdifgl", "ABCD-1FG1"], ["ABCD-EFG", null], ["ABCD-EFGU", null], ["ABCD-EFGHJ", null],
])("validates and normalizes confirmation input %s before sending", async (value, expected) => {
  const id = "A".repeat(43);
  const { root } = dom(`#cli-login=${id}`);
  const broker = api();
  await mountConsole(root as unknown as HTMLElement, broker).start();
  const article = root.children.find(child => child.tagName === "article")!;
  article.children.find(child => child.tagName === "label")!.children[0]!.value = value!;
  root.find("CLI ログインを承認").click(); await settle();
  if (expected === null) {
    expect(broker.decideCliLogin).not.toHaveBeenCalled();
    expect(broker.cliLogin).toHaveBeenCalledTimes(1);
    expect(root.text).toContain("確認コードが不正です（8 文字）");
  } else expect(broker.decideCliLogin).toHaveBeenCalledExactlyOnceWith(id, { decision: "approve", confirmationCode: expected });
});

it("consumes an authenticated CLI fragment so a new start opens the list", async () => {
  const id = "A".repeat(43);
  const { root, document } = dom(`#cli-login=${id}`);
  const broker = api();
  const app = mountConsole(root as unknown as HTMLElement, broker);
  await app.start();
  expect(document.defaultView!.history.replaceState).toHaveBeenCalledExactlyOnceWith(null, "", "/console?view=main");
  await app.start();
  expect(broker.list).toHaveBeenCalledExactlyOnceWith("pending");
  expect(broker.cliLogin).toHaveBeenCalledExactlyOnceWith(id);
});

it("continues to open the CLI locator when a sandbox forbids fragment removal", async () => {
  const id = "A".repeat(43);
  const { root, document } = dom(`#cli-login=${id}`);
  vi.mocked(document.defaultView!.history.replaceState).mockImplementation(() => { throw new Error("sandbox"); });
  const broker = api();
  await mountConsole(root as unknown as HTMLElement, broker).start();
  expect(broker.cliLogin).toHaveBeenCalledExactlyOnceWith(id);
  expect(root.text).toContain("ssh-host");
});

it.each(["request", "cli-login", "history", "github"])("preserves the %s screen and input across browser lifecycle events without refetching", async screen => {
  vi.resetModules();
  const id = "A".repeat(43);
  const { root, document } = dom(screen === "request" || screen === "cli-login" ? `#${screen}=${id}` : "");
  const browser = new EventTarget();
  const documentEvents = new EventTarget();
  Object.assign(document, {
    querySelector: () => root,
    addEventListener: documentEvents.addEventListener.bind(documentEvents),
  });
  const detail = { ...fixture(), content: { ...fixture().content, requestId: id } };
  const transport = vi.fn<typeof fetch>().mockImplementation(async path => {
    const url = String(path);
    if (url.endsWith("/session")) return Response.json({ authenticated: true });
    if (url.endsWith(`/cli-logins/${id}`)) return Response.json(cliDetail());
    if (url.endsWith(`/requests/${id}`)) return Response.json(detail);
    if (url.endsWith("/github")) return Response.json(githubLinkedIdentity);
    if (url.endsWith("/github/installations")) return Response.json({ installUrl: null, installations: [] });
    return Response.json({ requests: [], nextCursor: null });
  });
  vi.stubGlobal("document", document);
  vi.stubGlobal("window", browser);
  vi.stubGlobal("fetch", transport);
  try {
    await import("../src/main.js"); await settle();
    if (screen === "history") { root.find("判断の履歴").click(); await settle(); }
    if (screen === "github") { root.find("外部連携").click(); await settle(); }
    const article = root.walk().find(child => child.tagName === "article");
    const input = article?.children.find(child => child.tagName === "label")?.children[0];
    if (screen === "cli-login") { expect(input).toBeDefined(); input!.value = "ABCD-1234"; }
    expect(root.text).toContain({ request: "human-1", "cli-login": "ssh-host", history: "判断の履歴", github: "octocat" }[screen]);
    const children = [...root.children];
    const text = root.text;
    const calls = transport.mock.calls.length;
    for (const hidden of [true, false]) {
      Object.assign(document, { hidden });
      documentEvents.dispatchEvent(new Event("visibilitychange"));
      browser.dispatchEvent(new Event(hidden ? "blur" : "focus"));
      browser.dispatchEvent(Object.assign(new Event(hidden ? "pagehide" : "pageshow"), { persisted: true }));
      browser.dispatchEvent(new Event(hidden ? "offline" : "online"));
      await settle();
      expect(root.children).toEqual(children);
      expect(root.text).toBe(text);
      expect(transport).toHaveBeenCalledTimes(calls);
      if (input) expect(input.value).toBe("ABCD-1234");
    }
    if (screen === "request" || screen === "cli-login") {
      transport.mockResolvedValue(new Response(null, { status: 401 }));
      root.find(screen === "request" ? "この内容を承認" : "CLI ログインを承認").click(); await settle();
      expect(root.text).toContain("未ログイン");
      expect(root.text).not.toContain(screen === "request" ? "human-1" : "ssh-host");
    }
  } finally { vi.unstubAllGlobals(); }
});

it.each([false, true])("keeps the CLI approval and input intact while toggling the sidebar (mobile: %s)", async mobile => {
  const id = "A".repeat(43);
  const { root, document } = dom(`#cli-login=${id}`);
  const media = { matches: mobile, addEventListener: vi.fn() };
  Object.assign(document.defaultView!, { matchMedia: () => media });
  const shell = mountShell(root as unknown as HTMLElement);
  const broker = api();
  await mountConsole(shell.content, broker, { navigation: shell.navigation }).start();
  const nav = root.walk().find(node => node.tagName === "nav")!;
  const toggle = root.find(mobile ? "ナビゲーションを開く" : "サイドバーを折りたたむ");
  const article = root.walk().find(node => node.tagName === "article")!;
  const input = article.children.find(node => node.tagName === "label")!.children[0]!;
  input.value = "ABCD-1234";
  expect(nav.hidden).toBe(mobile);
  expect(toggle.attributes["aria-expanded"]).toBe(String(!mobile));
  expect(root.find("CLI ログイン").attributes["aria-current"]).toBe("page");
  for (let i = 0; i < 4; i++) toggle.click();
  expect(root.walk()).toContain(article);
  expect(input.value).toBe("ABCD-1234");
  expect(broker.cliLogin).toHaveBeenCalledExactlyOnceWith(id);
  expect(broker.list).not.toHaveBeenCalled();
  if (mobile) toggle.click();
  root.children[0]!.emit("keydown", { key: "Escape" });
  expect(toggle.attributes["aria-expanded"]).toBe("false");
  expect(toggle.focus).toHaveBeenCalled();
  expect(input.value).toBe("ABCD-1234");
  expect(broker.decideCliLogin).not.toHaveBeenCalled();
  root.find("ログアウト").click(); await settle();
  expect(nav.hidden).toBe(true);
  expect(toggle.hidden).toBe(true);
  expect(root.text).not.toContain("ssh-host");
});

it.each(["pending", "approved"] as const)("returns from a %s request to its list through the shell", async state => {
  const { root } = dom(`#request=${"A".repeat(43)}`);
  const shell = mountShell(root as unknown as HTMLElement);
  const broker = api();
  vi.mocked(broker.detail).mockResolvedValue({ ...fixture(), state, resolvedAt: state === "pending" ? null : 100 });
  await mountConsole(shell.content, broker, { navigation: shell.navigation }).start();
  const label = state === "pending" ? "承認待ち" : "判断の履歴";
  expect(root.find(label).attributes["aria-current"]).toBe("page");
  root.find(label).click(); await settle();
  expect(broker.list).toHaveBeenCalledExactlyOnceWith(state === "pending" ? "pending" : "resolved");
  expect((shell.content as unknown as Node).children.some(node => node.tagName === "article")).toBe(false);
});

it("opens external integrations directly and keeps the shell independent of services", async () => {
  const { root } = dom();
  const shell = mountShell(root as unknown as HTMLElement);
  const broker = api();
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(githubLinkedIdentity))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [] }));
  await mountConsole(shell.content, broker, { navigation: shell.navigation, githubApi: createGithubApi(transport) }).start();
  root.find("外部連携").click(); await settle();
  expect(transport).toHaveBeenCalledTimes(2);
  expect(root.find("外部連携").attributes["aria-current"]).toBe("page");
  expect(root.find("承認待ち").attributes["aria-current"]).toBe("false");
  const main = shell.content as unknown as Node;
  expect(main.text).toContain("octocat");
  expect(main.text).toContain("組織を連携");
  expect(main.text).not.toContain("承認待ちの申請");
  const source = readFileSync(new URL("../src/shell.ts", import.meta.url), "utf8");
  expect(source).not.toMatch(/github|GitHub/);
});

it("keeps the page shell free of introductory and offline explanations", () => {
  const html = readFileSync(new URL("../index.html", import.meta.url), "utf8");
  expect(html).not.toContain("<footer>");
  expect(html).not.toContain("<p>");
  expect(html).toContain('<html lang="ja">');
  expect(html).toContain('<div id="console" aria-busy="false"></div>');
  expect(html).toContain("<noscript>JavaScript が無効です。</noscript>");
});

it("keeps source free from markup sinks, persistent content storage and background resending", () => {
  const directory = new URL("../src/requests/", import.meta.url);
  const source = readdirSync(directory).filter(name => name.endsWith(".ts")).map(name => readFileSync(new URL(name, directory), "utf8")).join("\n") + readFileSync(new URL("../src/main.ts", import.meta.url), "utf8");
  expect(source).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|localStorage|indexedDB|serviceWorker|setInterval/);
});
