// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { createSignal } from "solid-js";
import { render } from "solid-js/web";
import { createGithubApi } from "../src/github/api.js";
import { GithubPage } from "../src/github/view.js";
import { Layout } from "../src/Layout.js";

const linked = { expectedUserId: 123, linked: { userId: 123, login: '<img src=x onerror="alert(1)">', linkedAt: 1700000000 } };
const unlinked = { expectedUserId: 123, linked: null };
const organization = { installationId: 77, accountId: 88, accountLogin: '<img src=x onerror="alert(2)">', suspended: false, removed: false, binding: null };
const binding = { id: "b".repeat(43), boundAt: 1700000000 };
const empty = { installUrl: null, installations: [] };
const disposers: (() => void)[] = [];
beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
afterEach(() => { for (const dispose of disposers.splice(0)) dispose(); document.body.replaceChildren(); vi.unstubAllGlobals(); });
async function settle(): Promise<void> { for (let i = 0; i < 30; i++) await Promise.resolve(); }
function button(root: Pick<ParentNode, "querySelectorAll">, label: string): HTMLButtonElement {
  const result = [...root.querySelectorAll("button")].find(item => (item.getAttribute("aria-label") ?? item.textContent) === label);
  if (!result) throw new Error(`Missing button: ${label}`);
  return result;
}
function organizations(root: Pick<ParentNode, "querySelectorAll">): HTMLElement { return root.querySelectorAll("article")[1]!; }
function drawer(root: ParentNode) { return root.querySelector("mitomein-drawer")!; }
async function dismiss(root: ParentNode) {
  const host = drawer(root);
  await host.updateComplete;
  host.shadowRoot!.querySelector("button")!.click();
}
function editIdentity(root: HTMLElement): void { button(root.querySelector("article")!, root.textContent!.includes("未連携") ? "連携" : "編集").click(); }
function editOrganization(root: HTMLElement): void { button(organizations(root), "編集").click(); }
function confirmRemoval(root: HTMLElement): HTMLButtonElement { button(drawer(root), "解除").click(); return button(drawer(root), "解除"); }
function mount(transport: typeof fetch, navigate = vi.fn(), onLoggedOut = vi.fn()) {
  const root = document.createElement("div"); document.body.appendChild(root);
  const dispose = render(() => <GithubPage api={createGithubApi(transport)} navigate={navigate} onLoggedOut={onLoggedOut} />, root);
  disposers.push(dispose);
  return { root, dispose, navigate, onLoggedOut };
}
it.each([{ expectedUserId: null, linked: null }, unlinked, linked])("renders identity safely and links once using the response URL: %j", async identity => {
  const url = "https://github.com/login/oauth/authorize?state=opaque";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(identity)).mockResolvedValueOnce(Response.json(empty)).mockResolvedValueOnce(Response.json({ authorizeUrl: url }));
  const { root, navigate } = mount(transport); await settle();
  const article = root.querySelector("article")!;
  expect(article.textContent).toContain(identity.linked ? "連携済み" : "未連携");
  expect(root.querySelector("img")).toBeNull();
  expect(root.textContent).not.toContain("期待 ID");
  if (identity.linked) { expect(article.textContent).toContain(identity.linked.login); expect(article.textContent).not.toContain("UTC"); }
  else expect(article.textContent).toBe("GitHub未連携連携");
  editIdentity(root);
  expect(drawer(root).heading).toBe("GitHub アカウント");
  if (identity.linked) expect(drawer(root).textContent).toContain("UTC");
  const link = button(drawer(root), "連携"); link.click(); link.click(); await settle();
  expect(transport).toHaveBeenCalledTimes(3);
  expect(transport).toHaveBeenNthCalledWith(1, "/v1/console/github", expect.objectContaining({ method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error" }));
  expect(transport).toHaveBeenNthCalledWith(3, "/v1/console/github/link", expect.objectContaining({ method: "POST", body: "{}" }));
  expect(navigate).toHaveBeenCalledExactlyOnceWith(url);
});
it("refetches after read or lost POST failures without retrying mutations or exposing details", async () => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(new Response("private", { status: 503 }))
    .mockResolvedValueOnce(Response.json(unlinked)).mockResolvedValueOnce(Response.json(empty)).mockRejectedValueOnce(new Error("private"))
    .mockResolvedValueOnce(Response.json(unlinked)).mockResolvedValueOnce(Response.json(empty));
  const { root, navigate } = mount(transport); await settle();
  expect(root.textContent).toContain("取得失敗"); expect(root.textContent).not.toContain("private");
  button(root, "再取得").click(); await settle(); editIdentity(root); button(drawer(root), "連携").click(); await settle();
  expect(root.textContent).toContain("取得失敗"); expect(root.textContent).not.toContain("private");
  button(root, "再取得").click(); await settle();
  expect(transport.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
  expect(navigate).not.toHaveBeenCalled();
});
it.each(["identity", "installations"])("clears state on expired %s reads", async stage => {
  const transport = vi.fn<typeof fetch>();
  if (stage === "installations") transport.mockResolvedValueOnce(Response.json(linked));
  transport.mockResolvedValueOnce(new Response(null, { status: 401 }));
  const { root, onLoggedOut } = mount(transport); await settle();
  expect(onLoggedOut).toHaveBeenCalledOnce(); expect(root.querySelector("article")).toBeNull();
});
it.each([
  { linked: true, suspended: false, removed: false, bound: false, canBind: true },
  { linked: false, suspended: false, removed: false, bound: false, canBind: false },
  { linked: true, suspended: true, removed: false, bound: false, canBind: false },
  { linked: true, suspended: false, removed: true, bound: false, canBind: false },
  { linked: true, suspended: false, removed: false, bound: true, canBind: false },
  { linked: false, suspended: true, removed: true, bound: true, canBind: false },
])("shows only bound organizations and eligible expanded candidates: %j", async state => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(state.linked ? linked : unlinked)).mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...organization, suspended: state.suspended, removed: state.removed, binding: state.bound ? binding : null }] }));
  const { root } = mount(transport); await settle(); const article = organizations(root);
  expect(article.textContent!.includes(organization.accountLogin)).toBe(state.bound);
  button(article, "組織を連携").click();
  expect(drawer(root).textContent!.includes(organization.accountLogin)).toBe(state.canBind);
  expect([...drawer(root).querySelectorAll("button")].some(item => item.textContent === "連携")).toBe(state.canBind);
  expect(root.querySelector("img")).toBeNull();
  if (state.canBind) expect(drawer(root).textContent).toContain("組織 ID88Installation ID77");
  if (state.bound) { expect(article.textContent).toContain("連携済み"); if (state.suspended) expect(article.textContent).toContain("停止"); if (state.removed) expect(article.textContent).toContain("削除済み"); }
  await dismiss(root); expect(drawer(root)).toBeNull();
});
it("uses only the supplied installation URL and makes detached installation controls inert", async () => {
  history.replaceState(null, "", "?installation_id=999");
  const url = "https://github.com/apps/mitomein/installations/new";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json({ installUrl: url, installations: [] }));
  const { root, navigate, dispose } = mount(transport); await settle();
  button(root, "組織を連携").click(); const install = button(root, "インストール"); install.click(); install.click();
  expect(navigate).toHaveBeenCalledExactlyOnceWith(url); expect(transport).toHaveBeenCalledTimes(2);
  dispose(); install.click(); expect(navigate).toHaveBeenCalledOnce(); history.replaceState(null, "", "/");
});
it.each(["link", "unlink", "bind", "unbind"] as const)("submits %s once and ignores retained buttons and late responses on unmount", async action => {
  let resolve!: (response: Response) => void;
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked))
    .mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...organization, binding: action === "unbind" ? binding : null }] }))
    .mockImplementationOnce(() => new Promise<Response>(done => { resolve = done; }));
  const { root, navigate, onLoggedOut, dispose } = mount(transport); await settle();
  if (action === "bind") button(organizations(root), "組織を連携").click();
  if (action === "link" || action === "unlink") editIdentity(root);
  if (action === "unbind") editOrganization(root);
  const target = action === "unlink" || action === "unbind" ? confirmRemoval(root) : button(drawer(root), "連携");
  target.click(); target.click(); await settle(); expect(transport).toHaveBeenCalledTimes(3);
  if (action === "bind" || action === "unbind") expect(transport).toHaveBeenNthCalledWith(3, action === "bind" ? "/v1/console/github/bindings" : "/v1/console/github/bindings/unbind", expect.objectContaining({ body: JSON.stringify(action === "bind" ? { installationId: 77 } : { bindingId: binding.id }) }));
  dispose(); resolve(action === "unbind" ? new Response(null, { status: 204 }) : action === "unlink" ? Response.json(unlinked) : Response.json({ authorizeUrl: "https://github.com/login/oauth/authorize?state=test" }));
  await settle(); target.click(); expect(transport).toHaveBeenCalledTimes(3); expect(navigate).not.toHaveBeenCalled(); expect(onLoggedOut).not.toHaveBeenCalled();
});
it.each(["identity", "installations"])("ignores late %s reads after unmount", async stage => {
  let resolve!: (response: Response) => void;
  const transport = vi.fn<typeof fetch>();
  if (stage === "installations") transport.mockResolvedValueOnce(Response.json(linked));
  transport.mockImplementationOnce(() => new Promise<Response>(done => { resolve = done; }));
  const { root, onLoggedOut, dispose } = mount(transport); await settle(); dispose();
  resolve(new Response(null, { status: 401 })); await settle();
  expect(onLoggedOut).not.toHaveBeenCalled(); expect(root.querySelector("article")).toBeNull(); expect(transport).toHaveBeenCalledTimes(stage === "identity" ? 1 : 2);
});
it("makes collapsed candidate buttons inert", async () => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json({ installUrl: "https://github.com/apps/mitomein/installations/new", installations: [organization] }));
  const { root, navigate } = mount(transport); await settle(); button(root, "組織を連携").click();
  const bind = button(drawer(root), "連携"); const install = button(root, "インストール"); await dismiss(root); bind.click(); install.click();
  expect(transport).toHaveBeenCalledTimes(2); expect(navigate).not.toHaveBeenCalled();
});
it.each(["identity", "organization"] as const)("requires explicit %s removal confirmation and leaves cancelled controls inert", async target => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...organization, binding }] }));
  const { root } = mount(transport); await settle();
  expect(root.textContent).not.toContain("連携日時"); expect(root.textContent).not.toContain("Installation ID");
  if (target === "identity") editIdentity(root); else editOrganization(root);
  const remove = button(drawer(root), "解除"); remove.click();
  expect(drawer(root).heading).toBe(target === "identity" ? "GitHub 連携の解除" : "組織連携の解除");
  expect(drawer(root).textContent).toContain("解除しますか？");
  expect(drawer(root).textContent).toContain("新規発行を停止");
  expect(drawer(root).textContent).toContain("発行済みトークンは残り得ます");
  expect(transport).toHaveBeenCalledTimes(2);
  const confirm = button(drawer(root), "解除"); await dismiss(root);
  confirm.click(); remove.click();
  expect(drawer(root)).toBeNull(); expect(transport).toHaveBeenCalledTimes(2);
});
it("navigates to the binding authorization response", async () => {
  const url = "https://github.com/login/oauth/authorize?state=binding";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json({ installUrl: null, installations: [organization] })).mockResolvedValueOnce(Response.json({ authorizeUrl: url }));
  const { root, navigate } = mount(transport); await settle(); button(root, "組織を連携").click(); button(drawer(root), "連携").click(); await settle();
  expect(navigate).toHaveBeenCalledExactlyOnceWith(url);
});
it("refreshes after unbinding, hides the former binding, and offers explicit rebinding", async () => {
  const url = "https://github.com/login/oauth/authorize?state=rebind";
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...organization, binding }] }))
    .mockResolvedValueOnce(new Response(null, { status: 204 })).mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json({ installUrl: null, installations: [organization] })).mockResolvedValueOnce(Response.json({ authorizeUrl: url }));
  const { root, navigate } = mount(transport); await settle(); editOrganization(root); const target = confirmRemoval(root); target.click(); target.click(); await settle();
  expect(transport).toHaveBeenCalledTimes(5); expect(root.textContent).not.toContain(organization.accountLogin); expect(navigate).not.toHaveBeenCalled();
  target.click(); expect(transport).toHaveBeenCalledTimes(5); button(root, "組織を連携").click(); button(drawer(root), "連携").click(); await settle(); expect(navigate).toHaveBeenCalledExactlyOnceWith(url);
});
it("refreshes after unlinking identity while preserving bound organizations", async () => {
  const installations = { installUrl: null, installations: [{ ...organization, binding }] };
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json(installations)).mockResolvedValueOnce(Response.json(unlinked)).mockResolvedValueOnce(Response.json(unlinked)).mockResolvedValueOnce(Response.json(installations));
  const { root, navigate } = mount(transport); await settle(); editIdentity(root); const target = confirmRemoval(root); target.click(); target.click(); await settle();
  expect(transport).toHaveBeenNthCalledWith(3, "/v1/console/github/unlink", expect.objectContaining({ method: "POST", body: "{}", credentials: "same-origin", cache: "no-store", redirect: "error" }));
  expect(root.querySelector("article")!.textContent).toBe("GitHub未連携連携"); expect(organizations(root).textContent).toContain("連携済み"); expect(navigate).not.toHaveBeenCalled(); target.click(); expect(transport).toHaveBeenCalledTimes(5);
});
it.each(["bind", "unbind", "unlink"] as const)("clears stale state on %s conflicts without automatic retry", async action => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json({ installUrl: null, installations: [{ ...organization, binding: action === "unbind" ? binding : null }] })).mockResolvedValueOnce(new Response("private detail", { status: 409 }));
  const { root } = mount(transport); await settle(); if (action === "bind") button(root, "組織を連携").click();
  if (action === "unlink") editIdentity(root);
  if (action === "unbind") editOrganization(root);
  const target = action === "bind" ? button(drawer(root), "連携") : confirmRemoval(root); target.click(); await settle(); target.click();
  expect(transport).toHaveBeenCalledTimes(3); expect(root.textContent).toContain("取得失敗"); expect(root.textContent).not.toContain("private"); expect(root.querySelector("article")).toBeNull();
});
it.each([401, 503])("clears identity after unlink status %s without retry", async status => {
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(linked)).mockResolvedValueOnce(Response.json(empty)).mockResolvedValueOnce(new Response("private detail", { status }));
  const { root, onLoggedOut } = mount(transport); await settle(); editIdentity(root); const target = confirmRemoval(root); target.click(); await settle(); target.click();
  expect(transport).toHaveBeenCalledTimes(3); expect(root.querySelector("article")).toBeNull(); expect(root.textContent).not.toContain("private"); expect(onLoggedOut).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
});

it.each([false, true])("preserves child input and mobile focus across sidebar and reactive shell changes (mobile: %s)", mobile => {
  const media = { matches: mobile, addEventListener: vi.fn(), removeEventListener: vi.fn() };
  vi.stubGlobal("matchMedia", () => media);
  const root = document.createElement("div"); document.body.appendChild(root);
  const [authenticated, setAuthenticated] = createSignal(true); const [policy, setPolicy] = createSignal(false); const [view, setView] = createSignal<"cli-login" | "resolved">("cli-login");
  const logout = vi.fn(() => setAuthenticated(false));
  disposers.push(render(() => <Layout authenticated={authenticated()} policyAvailable={policy()} view={view()} logout={logout}><article><input aria-label="CLI 確認コード" /></article></Layout>, root));
  const input = root.querySelector("input")!; input.value = "ABCD-1234";
  const nav = root.querySelector("nav")!; const main = root.querySelector("main")!;
  const toggle = button(root, mobile ? "ナビゲーションを開く" : "サイドバーを折りたたむ");
  expect(nav.hidden).toBe(mobile);
  const cli = root.querySelector('[aria-label="CLI ログイン"]')!;
  expect(cli.getAttribute("aria-current")).toBe("page"); expect(cli.matches("a,button")).toBe(false);
  for (let i = 0; i < 4; i++) toggle.click();
  setPolicy(true); setView("resolved"); expect(root.querySelector("input")).toBe(input); expect(input.value).toBe("ABCD-1234");
  expect(root.querySelector('a[href="/policies"]')!.closest<HTMLElement>(".authority-navigation")!.hidden).toBe(false);
  expect(root.querySelector('a[href="/requests/history"]')!.getAttribute("aria-current")).toBe("page");
  if (mobile) { toggle.click(); expect(main.inert).toBe(true); expect(root.querySelector<HTMLElement>(".skip-link")!.hidden).toBe(true); }
  root.querySelector(".app-shell")!.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
  expect(toggle.getAttribute("aria-expanded")).toBe("false"); expect(document.activeElement).toBe(toggle); expect(input.value).toBe("ABCD-1234");
  if (mobile) {
    toggle.click(); const link = root.querySelector<HTMLAnchorElement>('a[href="/requests"]')!;
    const event = new MouseEvent("click", { bubbles: true, cancelable: true });
    link.addEventListener("click", event => event.preventDefault(), { once: true }); link.dispatchEvent(event);
    expect(main.inert).toBe(false); expect(document.activeElement).toBe(main);
    toggle.click(); button(root, "ナビゲーションを閉じる").click();
  }
  const retainedLogout = button(root, "ログアウト"); retainedLogout.click(); expect(nav.hidden).toBe(true); expect(toggle.hidden).toBe(true); retainedLogout.click(); expect(logout).toHaveBeenCalledOnce();
});
it("leaves native navigation activation unintercepted and cleans up responsive listeners", () => {
  const media = { matches: false, addEventListener: vi.fn<(type: string, listener: () => void) => void>(), removeEventListener: vi.fn() }; vi.stubGlobal("matchMedia", () => media);
  const root = document.createElement("div"); document.body.appendChild(root);
  const dispose = render(() => <Layout authenticated view="pending" policyAvailable logout={() => undefined}><p>content</p></Layout>, root); disposers.push(dispose);
  const link = root.querySelector<HTMLAnchorElement>('a[href="/integrations"]')!;
  const event = new MouseEvent("click", { bubbles: true, cancelable: true, ctrlKey: true });
  let prevented = true; link.addEventListener("click", event => { prevented = event.defaultPrevented; event.preventDefault(); }); link.dispatchEvent(event); expect(prevented).toBe(false);
  const change = media.addEventListener.mock.calls[0]![1] as () => void; media.matches = true; change(); expect(root.querySelector<HTMLElement>("nav")!.hidden).toBe(true);
  dispose(); expect(media.removeEventListener).toHaveBeenCalledWith("change", change);
});
