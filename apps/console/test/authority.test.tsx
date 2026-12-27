// @vitest-environment jsdom
import { render } from "solid-js/web";
import type { JSX } from "solid-js";
import { PolicyPage } from "../src/authority/index.js";
import { afterEach, expect, it, vi } from "vitest";
import { createGithubApi } from "../src/github/api.js";
import { ApiError } from "../src/requests/api.js";
import { createAuthorityApi, createAuthorityId, type AuthorityApi } from "../src/authority/api.js";
import { createGithubAuthorityProvider } from "../src/authority/github.js";
import { localDate } from "../src/authority/forms.js";
import { classifyPermission, isSupportedPermissionLevel } from "../../broker/src/github/scope.js";
import { approved, parseAuthorityState, ruleDiff, type AuthorityState, type Mutation } from "../src/authority/model.js";

const cleanups: (() => void)[] = [];
afterEach(() => { for (const cleanup of cleanups.splice(0)) cleanup(); document.body.replaceChildren(); });
class DomNode {
  constructor(readonly element: HTMLElement) {}
  get ownerDocument(): Document { return document; }
  get textContent(): string { return this.element.tagName === "LABEL" ? this.element.firstChild?.textContent ?? "" : this.element.textContent ?? ""; }
  get tagName(): string { return this.element.tagName.toLowerCase(); }
  get children(): DomNode[] { return [...this.element.children].map(row => new DomNode(row as HTMLElement)); }
  get value(): string { return (this.element as HTMLInputElement).value; }
  set value(value: string) { (this.element as HTMLInputElement).value = value; }
  get disabled(): boolean { return (this.element as HTMLInputElement).disabled; }
  fire(name = "click"): void { this.element.dispatchEvent(new Event(name, { bubbles: true, cancelable: true })); }
  get text(): string { return this.element.textContent ?? ""; }
  all(tag?: string): DomNode[] { return [...this.element.querySelectorAll(tag ?? "*")].map(row => new DomNode(row as HTMLElement)); }
  button(title: string): DomNode { const result = this.all("button").find(row => row.textContent === title); if (!result) throw new Error(`Missing button: ${title}`); return result; }
  input(title: string, index = 0): DomNode { const row = this.all("label").filter(row => row.textContent === title)[index]?.element.querySelector("input,select"); if (!row) throw new Error(`Missing field: ${title}`); return new DomNode(row as HTMLElement); }
  mount(child: () => JSX.Element): void { cleanups.push(render(child, this.element)); }
}
function dom(): DomNode { const root = document.createElement("main"); document.body.append(root); return new DomNode(root); }
function mountAuthority(root: HTMLElement, api: AuthorityApi, options: { providers?: ReturnType<typeof provider>[]; createId?: () => string; onLoggedOut?: () => void; onAccessChange?: (allowed: boolean) => void } = {}) {
  const element = root instanceof DomNode ? root.element : root;
  const dispose = render(() => <PolicyPage api={api} githubApi={githubApi()} presetApi={{ read: async () => ({ provider: "github", permissions: [], presets: [], proposals: [] }), save: async () => {} }} onLoggedOut={options.onLoggedOut ?? (() => {})} onDenied={() => options.onAccessChange?.(false)} />, element);
  cleanups.push(dispose);
  return { async start() { await settle(); return element.textContent?.includes("ポリシー") ?? false; }, stop() { dispose(); } };
}
const capability = { resource: "github:repository:42", operation: "github:contents:read" };
const mandatory = { resource: "github:repository:42", operation: "github:workflows:write" };
const policy = (rules = [{ ...capability, effect: "Permit" }, { ...mandatory, effect: "Deny" }]) => JSON.stringify({ delegator: "human", principalSet: { kind: "delegator-cli-workloads" }, validFrom: 100, maxGrantDuration: 600, rules });
function fixture(): AuthorityState {
  return {
    now: 1700000000, administratorId: "opaque-compatibility", humans: [{ id: "human", issuer: "https://op.test", subject: "<img src=x onerror=alert(1)>" }],
    administrators: [], delegations: [],
    policies: [{ id: "approved", policyId: "human:human", version: 1, content: policy(), expiresAt: 1900000000, revokedAt: null },
      { id: "draft", policyId: "human:human", version: 2, content: policy([{ ...capability, effect: "Deny" }, { ...mandatory, effect: "Deny" }]), expiresAt: 1950000000, revokedAt: null }],
    approvals: [{ id: "approval", policyVersionId: "approved", humanId: "human", authorityReference: "instance-owner", approvedAt: 100, expiresAt: 1900000000, revokedAt: null }], actions: [],
  };
}
function api(state = fixture()): AuthorityApi { return { read: vi.fn().mockImplementation(async () => structuredClone(state)), mutate: vi.fn().mockResolvedValue(undefined) }; }
const githubApi = () => ({ ...createGithubApi(), installations: vi.fn().mockResolvedValue({ installUrl: null, installations: [{ installationId: 5, accountId: 7, accountLogin: "org", suspended: false, removed: false, binding: { id: "bound", boundAt: 1 } }] }) });
const provider = () => createGithubAuthorityProvider(githubApi());
async function settle(): Promise<void> { for (let i = 0; i < 40; i++) await Promise.resolve(); }
async function screen(client = api()) {
  const root = dom(); let sequence = 0;
  const app = mountAuthority(root as unknown as HTMLElement, client, { providers: [provider()], createId: () => `${++sequence}`.padStart(43, "a") });
  await app.start(); return { root, screen: app, client };
}
function draft(root: DomNode): void {
  root.button("ポリシーを作成").fire();
  root.input("ポリシー期限").value = localDate(2000000000);
  root.input("最長 Grant 期間（秒）").value = "900";
}

it("opens only the owner's policy without delegation or administrator records", async () => {
  const { root, client } = await screen();
  expect(root.all("h1")[0]?.textContent).toBe("ポリシー");
  expect(root.text).not.toContain("管理者"); expect(root.text).not.toContain("委譲を");
  expect(root.all("button").some(row => row.textContent === fixture().humans[0].subject)).toBe(false);
  draft(root); root.input("Repository ID").value = "99"; root.button("権限を追加").fire();
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_version_create", targetHumanId: "human", policy: expect.objectContaining({ delegator: "human" }) }));
});

it("creates a first policy with no delegation, administrator or existing policy", async () => {
  const state = fixture(); state.policies = []; state.approvals = [];
  const { root, client } = await screen(api(state)); draft(root);
  root.input("Repository ID").value = "42"; root.input("権限").value = "contents"; root.input("権限").fire("change"); root.button("権限を追加").fire();
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_version_create", policy: expect.objectContaining({ delegator: "human", rules: [{ resource: "github:repository:42", operation: "github:contents:read", effect: "Deny" }] }) }));
});

it("preserves absent creators and displays identity and policy details only as text", async () => {
  const { root } = await screen();
  expect(root.text).toContain("記録なし"); expect(root.text).toContain("<img src=x onerror=alert(1)>");
  expect(root.all("img")).toHaveLength(0); expect(root.text).toContain("未承認 1");
  expect(root.text).toContain("Permit → Deny"); expect(root.text).toContain("UTC");
});

it.each([404, 503])("keeps an accessible policy editable when optional presets are unavailable (%i)", async status => {
  const root = dom(); const client = githubApi(); const onDenied = vi.fn();
  cleanups.push(render(() => <PolicyPage api={api()} githubApi={client} presetApi={{ read: vi.fn().mockRejectedValue(new ApiError(status)), save: vi.fn() }} onLoggedOut={vi.fn()} onDenied={onDenied} />, root.element));
  await settle();
  expect(onDenied).not.toHaveBeenCalled();
  expect(root.text).toContain("Permission Set を取得できません");
  expect(client.installations).toHaveBeenCalledOnce();
  expect(root.element.querySelector("fieldset")?.disabled).toBe(false);
});

it.each([401, 403, 404])("clears policy and does not load integrations when access is denied %i", async status => {
  const root = dom(); const client = githubApi(); const onLoggedOut = vi.fn(); const onDenied = vi.fn(); const readPresets = vi.fn();
  cleanups.push(render(() => <PolicyPage api={{ read: vi.fn().mockRejectedValue(new ApiError(status)), mutate: vi.fn() }} githubApi={client} presetApi={{ read: readPresets, save: vi.fn() }} onLoggedOut={onLoggedOut} onDenied={onDenied}/>, root.element));
  await settle(); expect(root.text).not.toContain("human"); expect(client.installations).not.toHaveBeenCalled(); expect(readPresets).not.toHaveBeenCalled();
  expect(onDenied).toHaveBeenCalledTimes(status === 401 ? 0 : 1); expect(onLoggedOut).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
});

it("adds organization-wide current and future repository reads only to the draft, retaining existing rules", async () => {
  const { root, client } = await screen(); draft(root);
  root.button("組織の全リポジトリの読み取りを追加").fire();
  expect(client.mutate).not.toHaveBeenCalled();
  expect(root.text).toContain("今後作成・移管されるリポジトリ");
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_version_create", policy: expect.objectContaining({ rules: [
    { ...capability, effect: "Deny" }, { ...mandatory, effect: "Deny" },
    { resource: "github:repositories:7", operation: "github:metadata:read", effect: "Permit" },
    { resource: "github:repositories:7", operation: "github:contents:read", effect: "Permit" },
  ] }) }));
});

it("does not silently replace an existing effect with the read preset and allows deleting added rules", async () => {
  const state = fixture(); state.policies = [{ ...state.policies[1]!, content: policy([{ resource: "github:repositories:7", operation: "github:contents:read", effect: "Deny" }]) }];
  const { root, client } = await screen(api(state)); draft(root);
  root.button("組織の全リポジトリの読み取りを追加").fire();
  root.all("button").filter(row => row.textContent === "削除")[1]!.fire();
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ policy: expect.objectContaining({ rules: [
    { resource: "github:repositories:7", operation: "github:contents:read", effect: "Deny" },
  ] }) }));
});

it("guards empty policies and supplies editable new-policy defaults without automatic persistence", async () => {
  const state = fixture(); state.policies = []; state.approvals = [];
  const { root, client } = await screen(api(state)); root.button("ポリシーを作成").fire();
  expect(root.input("最長 Grant 期間（秒）").value).toBe("300");
  expect(root.input("ポリシー期限").value).toBe(localDate(state.now + 30 * 86400));
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).not.toHaveBeenCalled(); expect(root.text).toContain("ルールを1件以上追加してください");
});

it("preserves the latest v2 rules, effects and dates when editing", async () => {
  const { root, client } = await screen(); root.button("ポリシーを作成").fire();
  expect(root.input("適用開始").value).toBe(localDate(100));
  expect(Date.parse(root.input("ポリシー期限").value)).toBe(1950000000 * 1000);
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ expiresAt: 1950000000, policy: JSON.parse(fixture().policies[1]!.content) }));
});

it("offers repository writes for organization-wide repositories and rejects unsafe organization IDs", async () => {
  const p = provider(); await p.load(); const root = dom(); const add = vi.fn();
  root.mount(() => p.editor(root.ownerDocument, add));
  root.input("対象").value = "repositories"; root.input("対象").fire("change");
  expect(root.input("Repository ID").disabled).toBe(true);
  expect(root.input("権限").children.map(row => row.value)).toContain("workflows");
  root.input("権限").value = "contents"; root.input("権限").fire("change");
  root.input("水準").value = "write"; root.button("権限を追加").fire();
  expect(add).toHaveBeenCalledExactlyOnceWith({ resource: "github:repositories:7", operation: "github:contents:write" });
  for (const resource of ["github:repositories:0", "github:repositories:-1", "github:repositories:9007199254740992"]) expect(p.allowsPermit({ resource, operation: "github:contents:read" })).toBe(false);
  expect(p.allowsPermit({ resource: "github:repositories:7", operation: "github:contents:write" })).toBe(true);
  expect(p.allowsPermit({ resource: "github:repositories:7", operation: "github:workflows:write" })).toBe(false);
  root.input("組織").value = "9007199254740992"; root.button("組織の全リポジトリの読み取りを追加").fire(); expect(add).toHaveBeenCalledTimes(1);
});

it("explains that old empty policies delegate no permissions", async () => {
  const state = fixture(); state.policies[0]!.content = policy([]);
  const { root } = await screen(api(state));
  expect(root.text).toContain("ルールが空のため、権限を委譲しません");
});

it("creates distinct operation IDs in the required format", () => {
  const values = Array.from({ length: 10 }, createAuthorityId); expect(new Set(values).size).toBe(10);
  for (const value of values) expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
});

it("edits policy effects without enabling Permit for mandatory individual approval", async () => {
  const { root, client } = await screen(); draft(root);
  const effect = root.input("効果"); expect(effect.children.map(child => child.value)).toContain("Permit");
  const mandatoryEffect = root.input("効果", 1); expect(mandatoryEffect.children.map(child => child.value)).not.toContain("Permit");
  effect.value = "RequireApproval"; effect.fire("change"); mandatoryEffect.value = "Permit"; mandatoryEffect.fire("change");
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_version_create", expiresAt: 2000000000, policy: expect.objectContaining({ delegator: "human", maxGrantDuration: 900,
    principalSet: { kind: "delegator-cli-workloads" }, rules: [{ ...capability, effect: "RequireApproval" }, { ...mandatory, effect: "Deny" }] }) }));
});

it("validates required policy deadlines before sending", async () => {
  const { root, client } = await screen(); root.button("ポリシーを作成").fire(); root.input("ポリシー期限").value = ""; root.button("下書き保存").fire(); await settle();
  expect(client.mutate).not.toHaveBeenCalled(); expect(root.text).toContain("入力を確認してください");
});

it("approves the displayed draft with its deadline and current approved version", async () => {
  const { root, client } = await screen(); root.button("ポリシー v2 を承認").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_approve", targetId: "draft", targetHumanId: "human", expiresAt: 1950000000, replacesId: "approved" }));
});

it("revokes the explicitly chosen policy version", async () => {
  const { root, client } = await screen(); root.button("ポリシー v1 を取消").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_revoke", targetId: "approved", targetHumanId: "human" }));
});

it("preserves the exact operation on communication failure and retries only explicitly", async () => {
  const client = api(); vi.mocked(client.mutate).mockRejectedValueOnce(new Error("private network error"));
  const { root } = await screen(client); draft(root); const old = root.button("下書き保存"); old.fire(); old.fire(); await settle();
  expect(client.mutate).toHaveBeenCalledTimes(1); expect(root.text).toContain("送信結果不明"); expect(root.text).not.toContain("private");
  const first = structuredClone(vi.mocked(client.mutate).mock.calls[0]![0]); old.fire(); expect(client.mutate).toHaveBeenCalledTimes(1);
  root.button("同じ操作を再送").fire(); await settle(); expect(client.mutate).toHaveBeenCalledTimes(2);
  expect(vi.mocked(client.mutate).mock.calls[1]![0]).toEqual(first); expect(root.text).toContain("保存済み");
});

it("refreshes a 409 and requires a new explicit approval with the new replacement ID", async () => {
  const client = api(); const next = fixture(); next.policies[0]!.id = "new-basis"; next.approvals[0]!.policyVersionId = "new-basis";
  vi.mocked(client.read).mockResolvedValueOnce(fixture()).mockResolvedValue(next); vi.mocked(client.mutate).mockRejectedValueOnce(new ApiError(409));
  const { root } = await screen(client); const old = root.button("ポリシー v2 を承認"); old.fire(); await settle();
  expect(root.text).toContain("競合"); expect(client.read).toHaveBeenCalledTimes(2); expect(() => root.button("同じ操作を再送")).toThrow();
  old.fire(); expect(client.mutate).toHaveBeenCalledTimes(1); root.button("ポリシー v2 を承認").fire(); await settle();
  expect(vi.mocked(client.mutate).mock.calls[1]![0]).toMatchObject({ replacesId: "new-basis" });
  expect(vi.mocked(client.mutate).mock.calls[1]![0].id).not.toBe(vi.mocked(client.mutate).mock.calls[0]![0].id);
});

it("keeps unchanged policy input but discards drafts when the policy basis changes", async () => {
  const client = api(); const next = fixture(); next.policies[1]!.id = "updated"; next.policies[1]!.version = 3;
  vi.mocked(client.read).mockResolvedValueOnce(fixture()).mockResolvedValueOnce(fixture()).mockResolvedValue(next);
  const { root } = await screen(client); draft(root); const input = root.input("ポリシー期限"); const old = root.button("下書き保存");
  root.button("再取得").fire(); await settle(); expect(root.input("ポリシー期限").element).toBe(input.element);
  expect(input.value).toBe(localDate(2000000000)); root.button("再取得").fire(); await settle();
  expect(root.text).toContain("競合"); expect(root.all("form")).toHaveLength(0); old.fire(); expect(client.mutate).not.toHaveBeenCalled();
});

it.each([400, 401, 403, 404])("does not replay rejected mutations for status %i", async status => {
  const client = api(); vi.mocked(client.mutate).mockRejectedValue(new ApiError(status));
  const { root } = await screen(client); const old = root.button("ポリシー v1 を取消"); old.fire(); await settle(); old.fire();
  expect(client.mutate).toHaveBeenCalledTimes(1); expect(() => root.button("同じ操作を再送")).toThrow();
  if (status === 400) expect(root.text).toContain("入力を確認してください");
  else expect(root.text).not.toContain("human");
});

it("ignores late reads after leaving the screen", async () => {
  let resolve!: (state: AuthorityState) => void; const root = dom(); const client = api();
  vi.mocked(client.read).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
  const app = mountAuthority(root as unknown as HTMLElement, client); const start = app.start(); app.stop(); resolve(fixture());
  expect(await start).toBe(false); expect(root.text.trim()).toBe("");
});

it("keeps one mutation in flight and ignores its result after leaving", async () => {
  let resolve!: () => void; const client = api(); vi.mocked(client.mutate).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
  const { root, screen: app } = await screen(client); const old = root.button("ポリシー v1 を取消"); old.fire(); old.fire();
  expect(root.all("fieldset")[0]!.disabled).toBe(true); expect(client.mutate).toHaveBeenCalledTimes(1);
  app.stop(); resolve(); await settle(); old.fire(); expect(root.text.trim()).toBe(""); expect(client.read).toHaveBeenCalledTimes(1);
});

it("recomputes approval from Broker time and approval records", () => {
  const state = fixture(); const version = state.policies[0]!; expect(approved(state, version)).toBe(true);
  state.approvals[0]!.approvedAt = state.now + 1; expect(approved(state, version)).toBe(false);
  state.approvals[0]!.approvedAt = 1; state.approvals[0]!.revokedAt = 2; expect(approved(state, version)).toBe(false);
  state.approvals[0]!.revokedAt = null; state.now = version.expiresAt; expect(approved(state, version)).toBe(false);
  expect(ruleDiff([{ ...capability, effect: "Permit" }], [{ ...mandatory, effect: "Deny" }])).toEqual([
    { capability: { ...capability, effect: "Permit" }, before: "Permit", after: null }, { capability: { ...mandatory, effect: "Deny" }, before: null, after: "Deny" },
  ]);
});

it("keeps same-origin no-store API endpoints and validates mutation acknowledgements", async () => {
  const action = { id: "op", kind: "policy_revoke", targetHumanId: "human", targetId: "basis", actorHumanId: "human", actorAdministratorId: "opaque", actorSessionId: "session", replacesId: null, payload: "{}", expiresAt: null, occurredAt: 1 };
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(fixture())).mockResolvedValueOnce(Response.json({ action }, { status: 201 })).mockResolvedValueOnce(Response.json({ action: { ...action, id: "wrong" } }));
  const client = createAuthorityApi(transport); await client.read(); const body: Mutation = { id: "op", kind: "policy_revoke", targetHumanId: "human", targetId: "basis" }; await client.mutate(body);
  expect(transport).toHaveBeenNthCalledWith(1, "/v1/console/admin", expect.objectContaining({ method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error" }));
  expect(transport).toHaveBeenNthCalledWith(2, "/v1/console/admin/actions", expect.objectContaining({ method: "POST", body: JSON.stringify(body), headers: { Accept: "application/json", "Content-Type": "application/json" } }));
  await expect(client.mutate(body)).rejects.toThrow("Action mismatch");
});

it.each([400, 401, 403, 409, 503])("preserves status without exposing Problem Details %i", async status => {
  const client = createAuthorityApi(vi.fn<typeof fetch>().mockResolvedValue(new Response("private detail", { status })));
  await expect(client.read()).rejects.toMatchObject({ status, message: "Broker request failed" });
});

it("rejects malformed and multi-human responses rather than selecting an arbitrary person", () => {
  expect(parseAuthorityState(fixture())).toEqual(fixture());
  for (const corrupt of [null, {}, { ...fixture(), humans: [] }, { ...fixture(), humans: [...fixture().humans, ...fixture().humans] }, { ...fixture(), now: Infinity }, { ...fixture(), policies: [{ ...fixture().policies[0], content: "invalid" }] }]) expect(() => parseAuthorityState(corrupt)).toThrow();
});

it("does not silently change an unsupported existing Permit rule", async () => {
  const state = fixture(); state.policies = [{ ...state.policies[1]!, content: policy([{ resource: "other:resource", operation: "other:read", effect: "Permit" }]) }];
  const { root, client } = await screen(api(state)); draft(root); const effect = root.input("効果");
  expect(effect.value).toBe("Permit"); expect(effect.children.find(row => row.value === "Permit")?.disabled).toBe(true);
  root.button("下書き保存").fire(); await settle(); expect(client.mutate).not.toHaveBeenCalled();
  effect.value = "Deny"; effect.fire("change"); root.button("下書き保存").fire(); await settle(); expect(client.mutate).toHaveBeenCalledTimes(1);
});

it("keeps GitHub choices aligned with supported Broker permission levels", async () => {
  const p = provider(); await p.load(); const root = dom(); const add = vi.fn();
  root.mount(() => p.editor(root.ownerDocument, add));
  for (const target of ["repository", "organization"]) {
    root.input("対象").value = target; root.input("対象").fire("change");
    for (const option of root.input("権限").children) {
      const name = option.value; expect(classifyPermission(name)).not.toBe("unsupported");
      root.input("権限").value = name; root.input("権限").fire("change");
      const levels = root.input("水準").children.map(row => row.value);
      for (const level of ["read", "write"]) expect(levels.includes(level)).toBe(isSupportedPermissionLevel(name, level));
      expect(p.allowsPermit({ resource: `github:${target}:1`, operation: `github:${name}:${levels[0]}` })).toBe(classifyPermission(name) === "preapproved");
    }
  }
});

it("rejects unsafe repository IDs and deduplicates policy rules", async () => {
  const { root, client } = await screen(); draft(root);
  root.input("Repository ID").value = "9007199254740992"; root.button("権限を追加").fire();
  expect(root.text).toContain("入力を確認してください");
  root.input("Repository ID").value = "42"; root.input("権限").value = "contents"; root.input("権限").fire("change");
  root.button("権限を追加").fire(); root.button("権限を追加").fire(); root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ policy: expect.objectContaining({ rules: [{ ...capability, effect: "Deny" }, { ...mandatory, effect: "Deny" }] }) }));
});

it("filters inactive/unbound organizations and produces organization capabilities", async () => {
  const p = createGithubAuthorityProvider({ installations: vi.fn().mockResolvedValue({ installUrl: null, installations: [
    { installationId: 1, accountId: 7, accountLogin: "live", suspended: false, removed: false, binding: { id: "bound", boundAt: 1 } },
    { installationId: 2, accountId: 8, accountLogin: "unbound", suspended: false, removed: false, binding: null },
    { installationId: 3, accountId: 9, accountLogin: "suspended", suspended: true, removed: false, binding: { id: "old", boundAt: 1 } },
  ] }) });
  await p.load(); const root = dom(); const add = vi.fn(); root.mount(() => p.editor(root.ownerDocument, add));
  expect(root.input("組織").children.map(row => row.value)).toEqual(["7"]);
  root.input("対象").value = "organization"; root.input("対象").fire("change"); expect(root.input("Repository ID").disabled).toBe(true);
  root.button("権限を追加").fire(); expect(add).toHaveBeenCalledWith({ resource: "github:organization:7", operation: "github:organization_administration:read" });
  root.input("組織").value = "8"; root.button("権限を追加").fire(); expect(add).toHaveBeenCalledTimes(1);
});

it("displays safe-integer policy deadlines beyond the Date range without failing", async () => {
  const state = fixture(); state.policies[0]!.expiresAt = Number.MAX_SAFE_INTEGER;
  const { root } = await screen(api(state)); expect(root.text).toContain(`${Number.MAX_SAFE_INTEGER} Unix 秒`);
});

it("offers an explicit retry after an unavailable Broker", async () => {
  const client = api(); vi.mocked(client.read).mockRejectedValueOnce(new ApiError(503)); const root = dom(); const app = mountAuthority(root as unknown as HTMLElement, client);
  expect(await app.start()).toBe(false); expect(root.text).toContain("取得失敗"); expect(root.text).not.toContain("human");
  root.button("再取得").fire(); await settle(); expect(root.text).toContain("ポリシー"); expect(client.mutate).not.toHaveBeenCalled();
});
