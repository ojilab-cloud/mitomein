import { expect, it, vi } from "vitest";
import { mountShell } from "../src/shell.js";
import { mountConsole } from "../src/requests/app.js";
import { ApiError, type ConsoleApi } from "../src/requests/api.js";
import type { AuthorityApi, AuthorityState } from "../src/authority/index.js";
import type { GithubApi } from "../src/github/api.js";

class DomNode {
  children: DomNode[] = [];
  textContent = ""; value = ""; hidden = false; disabled = false;
  attributes: Record<string, string> = {};
  private listeners: Record<string, (() => void)[]> = {};
  focus = vi.fn();
  constructor(readonly ownerDocument: Document, readonly tagName: string) {}
  appendChild(node: DomNode): DomNode { this.children.push(node); return node; }
  replaceChildren(...children: DomNode[]): void { this.children = children; }
  setAttribute(name: string, value: string): void { this.attributes[name] = value; }
  addEventListener(name: string, listener: () => void): void { (this.listeners[name] ??= []).push(listener); }
  click(): void { for (const listener of this.listeners.click ?? []) listener(); }
  get text(): string { return [this.textContent, ...this.children.map(node => node.text)].join("\n"); }
  all(tag?: string): DomNode[] { return [...(tag === undefined || this.tagName === tag ? [this] : []), ...this.children.flatMap(child => child.all(tag))]; }
  button(label: string): DomNode {
    const button = this.all("button").find(node => node.attributes["aria-label"] === label || node.textContent === label);
    if (button === undefined) throw new Error(`Missing button: ${label}`);
    return button;
  }
}
const state = (): AuthorityState => ({ administratorId: "admin", now: 1700000000, humans: [{ id: "human", issuer: "https://op.test", subject: "person" }],
  administrators: [], delegations: [], policies: [], approvals: [], actions: [] });
const cliDetail = { label: "ssh-host", initiatorIp: "192.0.2.1", initiatorCountry: "JP", createdAt: 100, expiresAt: 4102444800, sessionLifetimeSeconds: 3600 };
function setup(fragment = "", mobile = false) {
  const location = { hash: fragment, pathname: "/", search: "" };
  const document = { defaultView: { location, history: { replaceState: () => { location.hash = ""; } }, matchMedia: () => ({ matches: mobile, addEventListener: vi.fn() }) }, createElement: (tag: string) => new DomNode(document as unknown as Document, tag) };
  const root = document.createElement("div"); const shell = mountShell(root as unknown as HTMLElement);
  const api: ConsoleApi = { session: vi.fn().mockResolvedValue(true), list: vi.fn().mockResolvedValue({ requests: [], nextCursor: null }), detail: vi.fn(), decide: vi.fn(), logout: vi.fn().mockResolvedValue(undefined), cliLogin: vi.fn().mockResolvedValue(cliDetail), decideCliLogin: vi.fn().mockResolvedValue("approved") };
  const authority: AuthorityApi = { read: vi.fn().mockImplementation(async () => state()), mutate: vi.fn().mockResolvedValue(undefined) };
  const github: GithubApi = { identity: vi.fn().mockResolvedValue({ expectedUserId: null, linked: null }), installations: vi.fn().mockResolvedValue({ installUrl: null, installations: [] }), link: vi.fn(), unlink: vi.fn(), bind: vi.fn(), unbind: vi.fn() };
  const app = mountConsole(shell.content, api, { navigation: shell.navigation, authorityApi: authority, githubApi: github });
  return { root, main: shell.content as unknown as DomNode, app, api, authority, github };
}
async function settle(): Promise<void> { for (let index = 0; index < 50; index++) await Promise.resolve(); }

it.each([false, true])("shows an administrator-only entry and connects management forms without replacing the shell (mobile %s)", async mobile => {
  const { root, main, app, authority, github } = setup("", mobile);
  expect(root.button("委譲権限").hidden).toBe(true);
  expect(root.button("ポリシー").hidden).toBe(true);
  expect(root.all("nav")[0]!.hidden).toBe(true);
  await app.start(); await settle();
  expect(root.button("委譲権限").hidden).toBe(false); expect(main.text).toContain("承認待ちの申請");
  const shell = root.children[0]; root.button("委譲権限").click(); await settle();
  expect(root.children[0]).toBe(shell); expect(main.text).toContain("委譲権限");
  expect(root.button("委譲権限").attributes["aria-current"]).toBe("page");
  expect(authority.read).toHaveBeenCalledTimes(2); expect(github.installations).toHaveBeenCalledTimes(1);
  expect(main.all("form")).toHaveLength(0); main.button("委譲を作成").click(); expect(main.text).toContain("委譲を登録");
  const expiry = main.all("label").find(node => node.textContent === "委譲期限")!.children[0]!; expiry.value = "2030-01-01T00:00:00";
  const save = main.button("委譲を登録");
  root.button(mobile ? "ナビゲーションを開く" : "サイドバーを折りたたむ").click();
  expect(expiry.value).toBe("2030-01-01T00:00:00");
  root.button("判断の履歴").click(); await settle(); save.click();
  expect(main.text).toContain("判断の履歴"); expect(authority.mutate).not.toHaveBeenCalled(); expect(root.button("委譲権限").hidden).toBe(false);
});

it.each([403, 404, 503])("preserves existing features and hides administration for status %i", async code => {
  const { root, main, app, authority, github } = setup();
  vi.mocked(authority.read).mockRejectedValue(new ApiError(code)); await app.start(); await settle();
  expect(main.text).toContain("承認待ちの申請"); expect(root.button("委譲権限").hidden).toBe(true); expect(root.button("ポリシー").hidden).toBe(true); expect(github.installations).not.toHaveBeenCalled();
  root.button("委譲権限").click(); await settle(); expect(authority.read).toHaveBeenCalledTimes(1);
  root.button("外部連携").click(); await settle(); expect(main.text).toContain("未連携");
  root.button("判断の履歴").click(); await settle(); expect(main.text).toContain("判断の履歴");
});

it("does not wait for administrator discovery or replace a CLI direct link and entered confirmation code", async () => {
  const { root, main, app, api, authority } = setup(`#cli-login=${"A".repeat(43)}`);
  let resolve!: (state: AuthorityState) => void;
  vi.mocked(authority.read).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
  await app.start(); const article = main.all("article")[0]!; const input = main.all("input")[0]!; input.value = "ABCD-1234";
  expect(root.button("委譲権限").hidden).toBe(true); expect(api.list).not.toHaveBeenCalled();
  resolve(state()); await settle();
  expect(root.button("委譲権限").hidden).toBe(false); expect(main.all("article")[0]).toBe(article); expect(input.value).toBe("ABCD-1234");
  expect(api.cliLogin).toHaveBeenCalledTimes(1); expect(api.list).not.toHaveBeenCalled();
  root.button("CLI ログインを承認").click(); await settle(); expect(api.decideCliLogin).toHaveBeenCalledWith("A".repeat(43), { decision: "approve", confirmationCode: "ABCD-1234" });
});

it("ignores administrator discovery that arrives after logout and keeps retained navigation inert", async () => {
  const { root, main, app, api, authority } = setup(); let resolve!: (state: AuthorityState) => void;
  vi.mocked(authority.read).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
  await app.start(); const history = root.button("判断の履歴"); root.button("ログアウト").click(); await settle();
  resolve(state()); await settle(); history.click(); root.button("委譲権限").click(); await settle();
  expect(main.text).toContain("未ログイン"); expect(root.all("nav")[0]!.hidden).toBe(true); expect(api.list).toHaveBeenCalledTimes(1);
});

it("invalidates management controls and late mutation results at logout", async () => {
  const { root, main, app, authority, api } = setup(); await app.start(); await settle(); root.button("委譲権限").click(); await settle();
  let resolve!: () => void; vi.mocked(authority.mutate).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
  const grant = main.button("管理者に任命"); grant.click(); root.button("ログアウト").click(); await settle(); resolve(); await settle(); grant.click();
  expect(main.text).toContain("未ログイン"); expect(main.text).not.toContain("person"); expect(authority.mutate).toHaveBeenCalledTimes(1); expect(authority.read).toHaveBeenCalledTimes(2); expect(api.logout).toHaveBeenCalledTimes(1);
});

it.each([401, 403])("handles removed administration access %i without retaining its controls", async code => {
  const { root, main, app, authority } = setup(); await app.start(); await settle();
  vi.mocked(authority.read).mockRejectedValueOnce(new ApiError(code)); root.button("委譲権限").click(); await settle();
  expect(root.button("委譲権限").hidden).toBe(true); expect(main.text).not.toContain("person");
  if (code === 401) { expect(main.text).toContain("未ログイン"); expect(root.all("nav")[0]!.hidden).toBe(true); }
  else expect(main.text).toContain("承認待ちの申請");
});

it("keeps logout usable while a selected feature fetch is pending", async () => {
  const { root, main, app, api } = setup(); await app.start(); await settle();
  vi.mocked(api.list).mockImplementationOnce(() => new Promise(() => {})); root.button("判断の履歴").click(); root.button("ログアウト").click(); await settle();
  expect(api.logout).toHaveBeenCalledTimes(1); expect(main.text).toContain("未ログイン");
});

it.each([false, true])("separates authority routes and retains the selected person's draft (mobile %s)", async mobile => {
  const { root, main, app, authority } = setup("", mobile);
  const two = state(); two.humans.push({ id: "other", issuer: "https://other.test", subject: "person" });
  vi.mocked(authority.read).mockResolvedValue(two);
  await app.start(); await settle(); root.button("委譲権限").click(); await settle();
  expect(main.all("h1")[0]!.textContent).toBe("委譲権限"); expect(main.all("form")).toHaveLength(0);
  main.button("person · https://other.test · other").click(); main.button("委譲を作成").click();
  const expiry = main.all("label").find(node => node.textContent === "委譲期限")!.children[0]!;
  expiry.value = "2030-01-01T00:00:00";
  const oldSave = main.button("委譲を登録");
  root.button("ポリシー").click(); await settle();
  expect(main.all("h1")[0]!.textContent).toBe("ポリシー"); expect(main.text).not.toContain("委譲を登録");
  expect(main.all("form")).toHaveLength(0); expect(main.all("h2")[0]!.textContent).toContain("other");
  oldSave.click(); expect(authority.mutate).not.toHaveBeenCalled();
  main.button("ポリシーを作成").click(); expect(main.all("form")).toHaveLength(1);
  root.button("委譲権限").click(); await settle(); expect(main.text).not.toContain("下書き保存");
  main.button("委譲を作成").click();
  expect(main.all("label").find(node => node.textContent === "委譲期限")!.children[0]).toBe(expiry);
  expect(expiry.value).toBe("2030-01-01T00:00:00");
  main.button("委譲を登録").click(); await settle();
  expect(authority.mutate).toHaveBeenCalledWith(expect.objectContaining({ targetHumanId: "other" }));
  expect(authority.read).toHaveBeenCalledTimes(3);
});

it("routes a 401 from administrator discovery through the normal logged-out state", async () => {
  const { root, main, app, authority } = setup(); vi.mocked(authority.read).mockRejectedValue(new ApiError(401));
  await app.start(); await settle(); expect(main.text).toContain("未ログイン"); expect(root.all("nav")[0]!.hidden).toBe(true);
});
