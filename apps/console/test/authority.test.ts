import { expect, it, vi } from "vitest";
import { ApiError } from "../src/requests/api.js";
import { createAuthorityApi, createAuthorityId, type AuthorityApi } from "../src/authority/api.js";
import { mountAuthority } from "../src/authority/app.js";
import { createGithubAuthorityProvider } from "../src/authority/github.js";
import { localDate } from "../src/authority/forms.js";
import { classifyPermission, isSupportedPermissionLevel } from "../../broker/src/github/scope.js";
import { approved, parseAuthorityState, ruleDiff, type AuthorityState, type Capability, type Mutation } from "../src/authority/model.js";

// The DOM port deliberately has no HTML parser or innerHTML sink. It does not verify browser layout.
class DomNode {
  children: DomNode[] = [];
  textContent = "";
  value = "";
  disabled = false;
  type = "";
  attributes: Record<string, string> = {};
  listeners: Record<string, ((event: { preventDefault(): void }) => void)[]> = {};
  constructor(readonly ownerDocument: Document, readonly tagName: string) {}
  appendChild(child: DomNode): DomNode { this.children.push(child); return child; }
  replaceChildren(...children: DomNode[]): void { this.children = children; }
  setAttribute(name: string, value: string): void { this.attributes[name] = value; }
  addEventListener(name: string, listener: (event: { preventDefault(): void }) => void): void { (this.listeners[name] ??= []).push(listener); }
  fire(name = "click"): void { for (const listener of this.listeners[name] ?? []) listener({ preventDefault() {} }); }
  get text(): string { return [this.textContent, ...this.children.map(child => child.text)].join("\n"); }
  all(tag?: string): DomNode[] { return [...(tag === undefined || this.tagName === tag ? [this] : []), ...this.children.flatMap(child => child.all(tag))]; }
  button(title: string): DomNode {
    const result = this.all("button").find(child => child.textContent === title || child.textContent.startsWith(title));
    if (result === undefined) throw new Error(`Missing button: ${title}`);
    return result;
  }
  input(title: string, index = 0): DomNode {
    const label = this.all("label").filter(child => child.textContent === title)[index];
    const input = label?.children.find(child => child.tagName === "input" || child.tagName === "select");
    if (input === undefined) throw new Error(`Missing field: ${title}`);
    return input;
  }
}
function dom(): DomNode {
  const document = { createElement: (tag: string) => new DomNode(document as unknown as Document, tag) };
  return new DomNode(document as unknown as Document, "main");
}
const capability = { resource: "github:repository:42", operation: "github:contents:read" };
const mandatory = { resource: "github:repository:42", operation: "github:workflows:write" };
const policy = (rules = [{ ...capability, effect: "Permit" }]) => JSON.stringify({ delegator: "human", principalSet: { kind: "delegator-cli-workloads" }, validFrom: 100, maxGrantDuration: 600, rules });
function fixture(): AuthorityState {
  return {
    now: 1700000000, administratorId: "admin", humans: [{ id: "human", issuer: "https://op.test", subject: "<img src=x onerror=alert(1)>" }],
    administrators: [{ id: "admin", humanId: "human", grantedByActionId: null, authorityReference: "bootstrap:record", grantedAt: 1, revokedAt: null, revokedByActionId: null }],
    delegations: [{ id: "delegation", humanId: "human", version: 1, scope: JSON.stringify({ capabilities: [capability, mandatory] }), authorityReference: "legacy", expiresAt: 1900000000, revokedAt: null }],
    policies: [{ id: "approved", policyId: "human:human", version: 1, content: policy(), expiresAt: 1900000000, revokedAt: null },
      { id: "draft", policyId: "human:human", version: 2, content: policy([{ ...capability, effect: "Deny" }]), expiresAt: 1950000000, revokedAt: null }],
    approvals: [{ id: "approval", policyVersionId: "approved", humanId: "approver", authorityReference: "administrator:former", approvedAt: 100, expiresAt: 1900000000, revokedAt: null }], actions: [],
  };
}
function api(state = fixture()): AuthorityApi { return { read: vi.fn().mockImplementation(async () => structuredClone(state)), mutate: vi.fn().mockResolvedValue(undefined) }; }
const provider = () => createGithubAuthorityProvider({ installations: vi.fn().mockResolvedValue({ installUrl: null, installations: [{ installationId: 5, accountId: 7, accountLogin: "org", suspended: false, removed: false, binding: { id: "bound", boundAt: 1 } }] }) });
async function settle(): Promise<void> { for (let i = 0; i < 40; i++) await Promise.resolve(); }
async function screen(client = api()) {
  const root = dom(); let sequence = 0;
  const screen = mountAuthority(root as unknown as HTMLElement, client, { providers: [provider()], createId: () => `${++sequence}`.padStart(43, "a") });
  await screen.start(); root.button(root.text.includes("委譲を編集") ? "委譲を編集" : "委譲を作成").fire(); return { root, screen, client };
}
function expiry(root: DomNode, name = "委譲期限"): void { root.input(name).value = localDate(2000000000); }

it("parses historical basis rows, preserves absent creators and displays only text", async () => {
  expect(parseAuthorityState(fixture())).toEqual(fixture());
  const { root, screen: app } = await screen(); app.show("policy");
  expect(root.text).toContain("記録なし");
  expect(root.text).toContain("<img src=x onerror=alert(1)>");
  expect(root.all("img")).toHaveLength(0);
  expect(root.text).toContain("未承認 1");
  expect(root.text).toContain("承認者");
  expect(root.text).toContain("approver");
  expect(root.text).toContain("Permit → Deny");
  expect(root.text).toContain("UTC");
});

it.each([401, 403])("does not display authority or fetch integrations for denied access %i", async status => {
  const root = dom(); const load = vi.fn(); const onLoggedOut = vi.fn(); const onAccessChange = vi.fn();
  const screen = mountAuthority(root as unknown as HTMLElement, { read: vi.fn().mockRejectedValue(new ApiError(status)), mutate: vi.fn() }, {
    providers: [{ title: "GitHub", load, editor: vi.fn(), allowsPermit: () => false }], onLoggedOut, onAccessChange,
  });
  expect(await screen.start()).toBe(false);
  expect(root.text).not.toContain("権限"); expect(load).not.toHaveBeenCalled();
  expect(onAccessChange).toHaveBeenLastCalledWith(false);
  expect(onLoggedOut).toHaveBeenCalledTimes(status === 401 ? 1 : 0);
});

it("creates operation IDs in the required format", () => {
  const values = Array.from({ length: 10 }, createAuthorityId);
  expect(new Set(values).size).toBe(10);
  for (const value of values) expect(value).toMatch(/^[A-Za-z0-9_-]{43}$/);
});

it("sends scoped capabilities and the exact current replacement basis without a SQL or JSON editor", async () => {
  const { root, client } = await screen();
  expiry(root);
  root.input("Repository ID").value = "99";
  root.input("権限").value = "contents"; root.input("権限").fire("change");
  root.input("水準").value = "write";
  root.button("権限を追加").fire();
  root.button("委譲を置換").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "delegation_set", targetHumanId: "human", replacesId: "delegation", expiresAt: 2000000000,
    capabilities: [capability, mandatory, { resource: "github:repository:99", operation: "github:contents:write" }] }));
  expect(client.read).toHaveBeenCalledTimes(2);
  expect(root.all("textarea")).toHaveLength(0);
});

it("registers a first delegation and validates required deadlines before sending", async () => {
  const state = fixture(); state.delegations = [];
  const { root, client } = await screen(api(state));
  root.button("委譲を登録").fire(); await settle(); expect(client.mutate).not.toHaveBeenCalled();
  expect(root.text).toContain("入力を確認してください");
  expiry(root); root.button("委譲を登録").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledWith(expect.objectContaining({ kind: "delegation_set", replacesId: null }));
});

it("edits Policy effects without enabling Permit for mandatory individual approval", async () => {
  const { root, client, screen: app } = await screen(); app.show("policy"); root.button("ポリシーを作成").fire();
  const effect = root.input("効果");
  expect(effect.children.map(child => child.value)).toContain("Permit");
  const mandatoryEffect = root.input("効果", 1);
  expect(mandatoryEffect.children.map(child => child.value)).not.toContain("Permit");
  effect.value = "RequireApproval"; effect.fire("change");
  mandatoryEffect.value = "Permit"; mandatoryEffect.fire("change");
  expiry(root, "ポリシー期限"); root.input("最長 Grant 期間（秒）").value = "900";
  root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledWith(expect.objectContaining({ kind: "policy_version_create", expiresAt: 2000000000, policy: expect.objectContaining({ delegator: "human", maxGrantDuration: 900,
    principalSet: { kind: "delegator-cli-workloads" }, rules: [{ ...capability, effect: "RequireApproval" }, { ...mandatory, effect: "Deny" }] }) }));
});

it("approves the displayed draft with its deadline and the current approved version", async () => {
  const { root, client, screen: app } = await screen(); app.show("policy");
  root.button("ポリシー v2 を承認").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_approve", targetId: "draft", targetHumanId: "human", expiresAt: 1950000000, replacesId: "approved" }));
});

it("shows only changed policy timing fields in the approval diff", async () => {
  const { root, screen: app } = await screen(); app.show("policy");
  const diff = root.all("section").find(row => row.children[0]?.textContent === "承認差分")!;
  expect(diff.text).toContain("期限の変更");
  expect(diff.text).not.toContain("適用開始の変更");
  expect(diff.text).not.toContain("最長 Grant 期間の変更");
  const state = fixture(); const next = JSON.parse(state.policies[1]!.content);
  next.validFrom = 200; next.maxGrantDuration = 900; state.policies[1]!.content = JSON.stringify(next);
  const changed = await screen(api(state)); changed.screen.show("policy");
  const changedDiff = changed.root.all("section").find(row => row.children[0]?.textContent === "承認差分")!;
  expect(changedDiff.text).toContain("適用開始の変更"); expect(changedDiff.text).toContain("600 → 900 秒");
});

it.each(["委譲を取消", "ポリシー v1 を取消", "管理者を解任"])("sends explicit revocation from %s", async title => {
  const { root, client, screen: app } = await screen(); if (title.startsWith("ポリシー")) app.show("policy"); root.button(title).fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: title === "委譲を取消" ? "delegation_revoke" : title === "ポリシー v1 を取消" ? "policy_revoke" : "administrator_revoke", targetId: title === "委譲を取消" ? "delegation" : title === "ポリシー v1 を取消" ? "approved" : "admin" }));
});

it("grants an administrator using fresh action and basis IDs", async () => {
  const state = fixture(); state.administrators = [];
  const { root, client } = await screen(api(state)); root.button("管理者に任命").fire(); await settle();
  const body = vi.mocked(client.mutate).mock.calls[0]![0];
  expect(body.kind).toBe("administrator_grant"); expect(body.targetId).not.toBe(body.id);
  expect(body.targetId).toMatch(/^[A-Za-z0-9_-]{43}$/);
});

it("preserves the complete submitted operation on communication failure and retries only on explicit action", async () => {
  const client = api(); vi.mocked(client.mutate).mockRejectedValueOnce(new Error("private network error"));
  const { root } = await screen(client); expiry(root);
  const old = root.button("委譲を置換"); old.fire(); old.fire(); await settle();
  expect(client.mutate).toHaveBeenCalledTimes(1); expect(root.text).toContain("送信結果不明"); expect(root.text).not.toContain("private");
  const first = structuredClone(vi.mocked(client.mutate).mock.calls[0]![0]);
  old.fire(); expect(client.mutate).toHaveBeenCalledTimes(1);
  root.button("同じ操作を再送").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledTimes(2); expect(vi.mocked(client.mutate).mock.calls[1]![0]).toEqual(first);
  expect(root.text).toContain("保存済み");
});

it("refreshes a 409 and requires a new explicit decision with a new replacement ID", async () => {
  const client = api(); const next = fixture(); next.delegations[0]!.id = "new-basis";
  vi.mocked(client.read).mockResolvedValueOnce(fixture()).mockResolvedValue(next);
  vi.mocked(client.mutate).mockRejectedValueOnce(new ApiError(409));
  const { root } = await screen(client); expiry(root); const old = root.button("委譲を置換"); old.fire(); await settle();
  expect(root.text).toContain("競合"); expect(client.read).toHaveBeenCalledTimes(2);
  expect(root.all("button").some(row => row.textContent === "同じ操作を再送")).toBe(false);
  old.fire(); expect(client.mutate).toHaveBeenCalledTimes(1);
  expiry(root); root.button("委譲を置換").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledTimes(2);
  expect(vi.mocked(client.mutate).mock.calls[1]![0]).toMatchObject({ replacesId: "new-basis" });
  expect(vi.mocked(client.mutate).mock.calls[1]![0].id).not.toBe(vi.mocked(client.mutate).mock.calls[0]![0].id);
});

it("discards a delegation draft when refresh observes a different basis instead of rebasing its old scope", async () => {
  const client = api(); const next = fixture();
  next.delegations[0]!.id = "narrower-basis"; next.delegations[0]!.version = 2;
  next.delegations[0]!.scope = JSON.stringify({ capabilities: [capability] });
  vi.mocked(client.read).mockResolvedValueOnce(fixture()).mockResolvedValue(next);
  const { root } = await screen(client); expiry(root);
  const old = root.button("委譲を置換");
  expect(root.text).toContain(mandatory.operation);
  root.button("再取得").fire(); await settle();
  expect(root.text).toContain("競合"); expect(root.all("form")).toHaveLength(0);
  old.fire(); expect(client.mutate).not.toHaveBeenCalled();
  root.button("委譲を編集").fire(); expect(root.input("委譲期限").value).toBe(localDate(1900000000));
  expiry(root); root.button("委譲を置換").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ replacesId: "narrower-basis", capabilities: [capability] }));
});

it("keeps delegation input on an unchanged basis but sends that exact basis when a race returns 409", async () => {
  const client = api(); const next = fixture(); next.delegations[0]!.id = "race-winner";
  next.delegations[0]!.scope = JSON.stringify({ capabilities: [capability] });
  vi.mocked(client.read).mockResolvedValueOnce(fixture()).mockResolvedValueOnce(fixture()).mockResolvedValue(next);
  vi.mocked(client.mutate).mockRejectedValueOnce(new ApiError(409));
  const { root } = await screen(client); expiry(root);
  const input = root.input("委譲期限"); root.button("再取得").fire(); await settle();
  expect(root.input("委譲期限")).toBe(input); expect(input.value).toBe(localDate(2000000000));
  const old = root.button("委譲を置換"); old.fire(); await settle();
  expect(client.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ replacesId: "delegation", capabilities: [capability, mandatory] }));
  expect(root.text).toContain("競合"); expect(root.input("委譲期限")).not.toBe(input);
  old.fire(); expect(client.mutate).toHaveBeenCalledTimes(1);
  expiry(root); root.button("委譲を置換").fire(); await settle();
  expect(vi.mocked(client.mutate).mock.calls[1]![0]).toMatchObject({ replacesId: "race-winner", capabilities: [capability] });
});

it.each(["policy", "delegation"])("invalidates a policy draft when its %s basis changes", async basis => {
  const client = api(); const next = fixture();
  if (basis === "policy") {
    next.policies[1]!.id = "updated-draft"; next.policies[1]!.version = 3;
    next.policies[1]!.content = policy([{ ...capability, effect: "RequireApproval" }]);
  } else {
    next.delegations[0]!.id = "updated-delegation";
    next.delegations[0]!.scope = JSON.stringify({ capabilities: [capability] });
  }
  vi.mocked(client.read).mockResolvedValueOnce(fixture()).mockResolvedValue(next);
  const { root, screen: app } = await screen(client); app.show("policy"); root.button("ポリシーを作成").fire();
  expiry(root, "ポリシー期限"); const old = root.button("下書き保存");
  root.button("再取得").fire(); await settle();
  expect(root.text).toContain("競合"); expect(root.all("form")).toHaveLength(0);
  old.fire(); expect(client.mutate).not.toHaveBeenCalled();
  root.button("ポリシーを作成").fire();
  expect(root.input("ポリシー期限").value).toBe("");
  expect(root.all("label").filter(row => row.textContent === "効果")).toHaveLength(basis === "policy" ? 2 : 1);
  if (basis === "policy") expect(root.input("効果").value).toBe("RequireApproval");
});

it.each([401, 403])("clears managed data and retained controls after mutation denial %i", async code => {
  const client = api(); vi.mocked(client.mutate).mockRejectedValue(new ApiError(code));
  const { root } = await screen(client); const old = root.button("委譲を取消"); old.fire(); await settle(); old.fire();
  expect(client.mutate).toHaveBeenCalledTimes(1); expect(root.text).not.toContain("human"); expect(root.text).not.toContain("権限");
  if (code === 401) expect(root.text).toContain("未ログイン");
});

it("ignores late reads and mutations after leaving the screen", async () => {
  let resolve!: (state: AuthorityState) => void;
  const root = dom(); const client = api(); vi.mocked(client.read).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
  const screen = mountAuthority(root as unknown as HTMLElement, client);
  const start = screen.start(); screen.stop(); resolve(fixture()); expect(await start).toBe(false); expect(root.text.trim()).toBe("");
  const second = await screenWithPending();
  second.screen.stop(); second.resolve(); await settle(); second.old.fire();
  expect(second.root.text.trim()).toBe(""); expect(second.client.read).toHaveBeenCalledTimes(1); expect(second.client.mutate).toHaveBeenCalledTimes(1);
});
async function screenWithPending() {
  let resolve!: () => void; const client = api(); vi.mocked(client.mutate).mockImplementationOnce(() => new Promise(done => { resolve = done; }));
  const result = await screen(client); const old = result.root.button("委譲を取消"); old.fire();
  return { ...result, resolve, old };
}

it("recomputes active versions from Broker time and explicit approval rows", () => {
  const state = fixture(); const version = state.policies[0]!;
  expect(approved(state, version)).toBe(true);
  state.approvals[0]!.approvedAt = state.now + 1; expect(approved(state, version)).toBe(false);
  state.approvals[0]!.approvedAt = 1; state.approvals[0]!.revokedAt = 2; expect(approved(state, version)).toBe(false);
  state.approvals[0]!.revokedAt = null; state.now = version.expiresAt; expect(approved(state, version)).toBe(false);
  expect(ruleDiff([{ ...capability, effect: "Permit" }], [{ ...mandatory, effect: "Deny" }])).toEqual([
    { capability: { ...capability, effect: "Permit" }, before: "Permit", after: null },
    { capability: { ...mandatory, effect: "Deny" }, before: null, after: "Deny" },
  ]);
});

it("uses same-origin no-store JSON requests and validates the mutation acknowledgement", async () => {
  const action = { id: "op", kind: "delegation_revoke", targetHumanId: "human", targetId: "basis", actorHumanId: "actor", actorAdministratorId: "admin", actorSessionId: "session", replacesId: null, payload: "{}", expiresAt: null, occurredAt: 1 };
  const transport = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(fixture())).mockResolvedValueOnce(Response.json({ action }, { status: 201 })).mockResolvedValueOnce(Response.json({ action: { ...action, id: "wrong" } }));
  const client = createAuthorityApi(transport); await client.read();
  const body: Mutation = { id: "op", kind: "delegation_revoke", targetHumanId: "human", targetId: "basis" };
  await client.mutate(body);
  expect(transport).toHaveBeenNthCalledWith(1, "/v1/console/admin", expect.objectContaining({ method: "GET", credentials: "same-origin", cache: "no-store", redirect: "error" }));
  expect(transport).toHaveBeenNthCalledWith(2, "/v1/console/admin/actions", expect.objectContaining({ method: "POST", body: JSON.stringify(body), headers: { Accept: "application/json", "Content-Type": "application/json" } }));
  await expect(client.mutate(body)).rejects.toThrow("Action mismatch");
});

it.each([400, 401, 403, 409, 503])("preserves status without exposing Problem Details %i", async status => {
  const client = createAuthorityApi(vi.fn<typeof fetch>().mockResolvedValue(new Response("private detail", { status })));
  await expect(client.read()).rejects.toMatchObject({ status, message: "Broker request failed" });
});

it("rejects malformed authority payloads rather than rendering partial data", () => {
  for (const corrupt of [null, {}, { ...fixture(), now: Infinity }, { ...fixture(), policies: [{ ...fixture().policies[0], content: "invalid" }] }, { ...fixture(), delegations: [{ ...fixture().delegations[0], scope: "{}" }] }]) expect(() => parseAuthorityState(corrupt)).toThrow();
});

it("keeps browser GitHub choices aligned with Broker classifications and supported levels", async () => {
  const p = provider(); await p.load(); const root = dom(); const add = vi.fn();
  root.appendChild(p.editor(root.ownerDocument, add) as unknown as DomNode);
  for (const target of ["repository", "organization"]) {
    root.input("対象").value = target; root.input("対象").fire("change");
    for (const option of root.input("権限").children) {
      const name = option.value;
      expect(classifyPermission(name)).not.toBe("unsupported");
      root.input("権限").value = name; root.input("権限").fire("change");
      const levels = root.input("水準").children.map(row => row.value);
      for (const level of ["read", "write"]) expect(levels.includes(level)).toBe(isSupportedPermissionLevel(name, level));
      expect(p.allowsPermit({ resource: `github:${target}:1`, operation: `github:${name}:${levels[0]}` })).toBe(classifyPermission(name) === "preapproved");
    }
  }
});

it("does not silently change an unknown provider's existing Permit rule", async () => {
  const state = fixture(); state.policies = [{ ...state.policies[1]!, content: policy([{ resource: "other:resource", operation: "other:read", effect: "Permit" }]) }];
  const { root, client, screen: app } = await screen(api(state)); app.show("policy"); root.button("ポリシーを作成").fire();
  const effect = root.input("効果"); expect(effect.value).toBe("Permit"); expect(effect.children.find(row => row.value === "Permit")?.disabled).toBe(true);
  expiry(root, "ポリシー期限"); root.button("下書き保存").fire(); await settle();
  expect(client.mutate).not.toHaveBeenCalled(); expect(root.text).toContain("入力を確認してください");
  effect.value = "Deny"; effect.fire("change"); root.button("下書き保存").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledTimes(1);
});

it("rejects unsafe repository IDs and deduplicates capability additions", async () => {
  const { root, client } = await screen();
  root.input("Repository ID").value = "9007199254740992"; root.button("権限を追加").fire();
  expect(root.text).toContain("入力を確認してください");
  root.input("Repository ID").value = "42"; root.input("権限").value = "contents"; root.input("権限").fire("change");
  root.button("権限を追加").fire(); root.button("権限を追加").fire(); expiry(root); root.button("委譲を置換").fire(); await settle();
  expect(client.mutate).toHaveBeenCalledWith(expect.objectContaining({ capabilities: [capability, mandatory] }));
});

it("displays safe-integer deadlines beyond the JavaScript Date range without failing", async () => {
  const state = fixture(); state.delegations[0]!.expiresAt = Number.MAX_SAFE_INTEGER;
  const { root } = await screen(api(state)); expect(root.text).toContain(`${Number.MAX_SAFE_INTEGER} Unix 秒`);
  expect(root.input("委譲期限").value).toBe("");
});

it("keeps a single mutation in flight and disables the management controls", async () => {
  const result = await screenWithPending();
  expect(result.root.all("fieldset")[0]!.disabled).toBe(true);
  result.old.fire(); expect(result.client.mutate).toHaveBeenCalledTimes(1);
  result.resolve(); await settle(); expect(result.root.all("fieldset")[0]!.disabled).toBe(false);
});

it("does not offer mutation replay for validation errors", async () => {
  const client = api(); vi.mocked(client.mutate).mockRejectedValueOnce(new ApiError(400));
  const { root } = await screen(client); root.button("委譲を取消").fire(); await settle();
  expect(root.text).toContain("入力を確認してください");
  expect(root.all("button").some(row => row.textContent === "同じ操作を再送")).toBe(false);
  expect(client.read).toHaveBeenCalledTimes(1);
});

it("offers an explicit read retry after an unavailable Broker without showing managed data", async () => {
  const client = api(); vi.mocked(client.read).mockRejectedValueOnce(new ApiError(503));
  const root = dom(); const app = mountAuthority(root as unknown as HTMLElement, client);
  expect(await app.start()).toBe(false); expect(root.text).toContain("取得失敗"); expect(root.text).not.toContain("human");
  root.button("再取得").fire(); await settle(); expect(root.text).toContain("権限"); expect(client.mutate).not.toHaveBeenCalled();
});

it("filters inactive/unbound GitHub organizations and produces organization capabilities", async () => {
  const p = createGithubAuthorityProvider({ installations: vi.fn().mockResolvedValue({ installUrl: null, installations: [
    { installationId: 1, accountId: 7, accountLogin: "live", suspended: false, removed: false, binding: { id: "bound", boundAt: 1 } },
    { installationId: 2, accountId: 8, accountLogin: "unbound", suspended: false, removed: false, binding: null },
    { installationId: 3, accountId: 9, accountLogin: "suspended", suspended: true, removed: false, binding: { id: "old", boundAt: 1 } },
  ] }) });
  await p.load(); const root = dom(); const add = vi.fn<(capability: Capability) => void>();
  root.appendChild(p.editor(root.ownerDocument, add) as unknown as DomNode);
  expect(root.input("組織").children.map(row => row.value)).toEqual(["7"]);
  root.input("対象").value = "organization"; root.input("対象").fire("change");
  expect(root.input("Repository ID").disabled).toBe(true);
  root.button("権限を追加").fire(); expect(add).toHaveBeenCalledWith({ resource: "github:organization:7", operation: "github:organization_administration:read" });
  root.input("組織").value = "8"; root.button("権限を追加").fire(); expect(add).toHaveBeenCalledTimes(1);
});
