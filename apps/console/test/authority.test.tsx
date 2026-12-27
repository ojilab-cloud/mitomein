// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { PolicyPage } from "../src/authority/index.js";
import type { AuthorityApi } from "../src/authority/api.js";
import type { AuthorityState, Policy, DiscoveredPermission } from "../src/authority/model.js";
import { createGithubApi } from "../src/github/api.js";
import { ApiError } from "../src/requests/api.js";
const setId = "S".repeat(43); const policyId = "P".repeat(43); const sessionId = "A".repeat(43); const otherSession = "B".repeat(43);
const permission = { provider: "github" as const, resource: "github:repository:42", operation: "github:contents:read" };
const discovery: DiscoveredPermission[] = [{ name: "contents", level: "write", resource: "repository", levels: ["read", "write"], mandatory: false }, { name: "workflows", level: "write", resource: "repository", levels: ["write"], mandatory: true }];
function fixture(): AuthorityState { return { now: 1700000000, humanId: "human", sets: [{ id: setId, name: "Read code", description: "<img src=x>", permissions: [permission], createdAt: 100, retiredAt: null }], policies: [], sessions: [{ id: sessionId, label: "same host", expiresAt: 1900000000 }, { id: otherSession, label: "same host", expiresAt: 1950000000 }], proposals: [] }; }
function policy(): Policy { return { id: policyId, name: "Daily", description: "", condition: { kind: "cli" }, permissionSetId: setId, rule: "Permit", expiresAt: null, maxGrantDuration: 600, createdAt: 100, revokedAt: null }; }
const cleanups: (() => void)[] = [];
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, "showModal", { configurable: true, value: function (this: HTMLDialogElement) { this.open = true; } });
  Object.defineProperty(HTMLDialogElement.prototype, "close", { configurable: true, value: function (this: HTMLDialogElement) { this.open = false; } });
});
afterEach(() => { cleanups.splice(0).forEach(dispose => dispose()); document.body.replaceChildren(); vi.restoreAllMocks(); });
async function settle() { for (let i = 0; i < 40; i++) await Promise.resolve(); }
function button(root: ParentNode, title: string): HTMLButtonElement { const found = [...root.querySelectorAll("button")].find(row => row.textContent === title); if (!found) throw Error(`Missing ${title}`); return found; }
function field(root: ParentNode, label: string): HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement { const found = [...root.querySelectorAll("label")].find(row => row.firstChild?.textContent === label)?.querySelector("input,select,textarea"); if (!found) throw Error(`Missing ${label}`); return found as HTMLInputElement; }
function input(root: ParentNode, label: string, value: string, event = "input") { const element = field(root, label); element.value = value; element.dispatchEvent(new Event(event, { bubbles: true })); }
function submit(root: ParentNode) { root.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); }
async function screen(options: { state?: AuthorityState; mode?: "policy" | "permission-sets"; failDiscovery?: boolean; failInstallations?: boolean; failRead?: number; mutate?: AuthorityApi["mutate"] } = {}) {
  const state = options.state ?? fixture(); const root = document.createElement("main"); document.body.append(root);
  const api: AuthorityApi = { read: options.failRead ? vi.fn().mockRejectedValue(new ApiError(options.failRead)) : vi.fn().mockImplementation(async () => structuredClone(state)), permissions: options.failDiscovery ? vi.fn().mockRejectedValue(new ApiError(503)) : vi.fn().mockResolvedValue(discovery), mutate: options.mutate ?? vi.fn().mockResolvedValue(undefined) };
  const loggedOut = vi.fn(); const denied = vi.fn();
  cleanups.push(render(() => <PolicyPage api={api} githubApi={{ ...createGithubApi(), installations: options.failInstallations ? vi.fn().mockRejectedValue(new ApiError(503)) : vi.fn().mockResolvedValue({ installUrl: null, installations: [{ installationId: 5, accountId: 7, accountLogin: "org", binding: { id: "bound", boundAt: 100 }, suspended: false, removed: false }] }) }} mode={options.mode ?? "policy"} onLoggedOut={loggedOut} onDenied={denied}/>, root));
  await settle(); return { root, api, state, loggedOut, denied };
}
it("creates a final independent policy with no expiry and no separate approval or version", async () => { const { root, api } = await screen(); button(root, "ポリシーを作成").click(); input(root, "名前", "  Daily  "); input(root, "ルール", "Permit", "change"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledExactlyOnceWith({ kind: "policy_create", name: "Daily", description: "", permissionSetId: setId, condition: { kind: "cli" }, rule: "Permit", expiresAt: null, maxGrantDuration: 600 }); expect(root.textContent).not.toContain("Deny"); expect(root.textContent).not.toContain("未承認"); });
it("distinguishes same-label sessions by full ID and expiry and binds only exact selected ID", async () => { const { root, api } = await screen(); button(root, "ポリシーを作成").click(); input(root, "名前", "Session"); expect(root.querySelector('[name="sessionId"]')).toBeNull(); input(root, "条件", "cli-session", "change"); const select = field(root, "CLI セッション") as HTMLSelectElement; expect(select.textContent).toContain(sessionId); expect(select.textContent).toContain(otherSession); expect(select.options[1]?.textContent).not.toBe(select.options[2]?.textContent); input(root, "CLI セッション", otherSession, "change"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledWith(expect.objectContaining({ condition: { kind: "cli-session", sessionId: otherSession } })); });
it("requires a live exact session and a future optional expiry", async () => { const { root, api } = await screen(); button(root, "ポリシーを作成").click(); input(root, "名前", "Session"); input(root, "条件", "cli-session", "change"); submit(root); expect(api.mutate).not.toHaveBeenCalled(); input(root, "CLI セッション", sessionId, "change"); input(root, "有効期限（任意）", "2020-01-01T00:00:00"); submit(root); expect(api.mutate).not.toHaveBeenCalled(); input(root, "有効期限（任意）", "2035-01-01T00:00:00"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledWith(expect.objectContaining({ expiresAt: Date.parse("2035-01-01T00:00:00") / 1000 })); });
it("keeps multiple independent policies and clones without changing or revoking the source", async () => { const state = fixture(); state.policies = [policy(), { ...policy(), id: "Q".repeat(43), name: "Other", rule: "ApprovalRequest" }]; const { root, api } = await screen({ state }); expect(root.querySelectorAll("[data-policy-id]")).toHaveLength(2); button(root.querySelector("article")!, "複製").click(); expect(field(root, "名前").value).toContain("Daily"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ kind: "policy_create", permissionSetId: setId, expiresAt: null })); });
it("makes revocation an explicit irreversible confirmation", async () => { const state = fixture(); state.policies = [policy()]; const { root, api } = await screen({ state }); button(root, "取り消す").click(); expect(api.mutate).not.toHaveBeenCalled(); expect(root.textContent).toContain("元に戻せません"); button(root, "確定する").click(); await settle(); expect(api.mutate).toHaveBeenCalledExactlyOnceWith({ kind: "policy_revoke", id: policyId }); });
it("prevents retirement while any unexpired unrevoked policy references a set", async () => { const state = fixture(); state.policies = [policy()]; const { root } = await screen({ state, mode: "permission-sets" }); expect(button(root, "廃止する").disabled).toBe(true); expect(root.querySelector("img")).toBeNull(); expect(root.textContent).toContain("<img src=x>"); });
it.each(["expired", "revoked"])("allows retirement after the only reference is %s", async status => { const state = fixture(); state.policies = [{ ...policy(), ...(status === "expired" ? { expiresAt: 100 } : { revokedAt: 100 }) }]; const { root, api } = await screen({ state, mode: "permission-sets" }); button(root, "廃止する").click(); button(root, "確定する").click(); await settle(); expect(api.mutate).toHaveBeenCalledExactlyOnceWith({ kind: "set_retire", id: setId }); });
it("creates a pure Permission Set using discovery and suppresses duplicate permissions", async () => { const { root, api } = await screen({ mode: "permission-sets" }); button(root, "Permission Set を作成").click(); input(root, "名前", "Custom"); input(root, "リソース", "github:repository:42"); input(root, "操作", "github:contents:read", "change"); button(root, "権限を追加").click(); button(root, "権限を追加").click(); expect(root.textContent).toContain("同じ権限"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledExactlyOnceWith({ kind: "set_create", name: "Custom", description: "", permissions: [permission] }); });
it("applies developer templates only as input helpers with no mandatory operations or policy mutation", async () => { const { root, api } = await screen({ mode: "permission-sets" }); button(root, "Permission Set を作成").click(); input(root, "名前", "Dev"); input(root, "リソース", "github:repositories:7"); input(root, "テンプレート", "developer", "change"); button(root, "テンプレートを適用").click(); expect(api.mutate).not.toHaveBeenCalled(); expect([...root.querySelectorAll("form .authority-capability")].map(row => row.textContent).join(" ")).not.toContain("github:workflows:write"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledWith(expect.objectContaining({ kind: "set_create", permissions: [{ ...permission, resource: "github:repositories:7" }, { ...permission, resource: "github:repositories:7", operation: "github:contents:write" }] })); });
it("clones a set retaining permissions but not its ID or retirement", async () => { const state = fixture(); state.sets[0]!.retiredAt = 100; const { root, api } = await screen({ mode: "permission-sets", state }); button(root, "複製").click(); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledWith({ kind: "set_create", name: "Read code (複製)", description: "<img src=x>", permissions: [permission] }); });
it("rejects empty sets and keeps unsupported Permit disabled", async () => { const { root, api } = await screen({ mode: "permission-sets" }); button(root, "Permission Set を作成").click(); input(root, "名前", "Empty"); submit(root); expect(api.mutate).not.toHaveBeenCalled(); expect(root.textContent).toContain("権限を1件以上"); const state = fixture(); state.sets[0]!.permissions = [{ ...permission, operation: "github:workflows:write" }]; const second = await screen({ state }); button(second.root, "ポリシーを作成").click(); expect(second.root.querySelector<HTMLOptionElement>('[value="Permit"]')!.disabled).toBe(true); });
it("retains management when discovery and linked resource choices independently fail", async () => { const { root, api } = await screen({ failDiscovery: true, failInstallations: true }); expect(root.textContent).toContain("権限の候補を取得できません"); expect(root.textContent).toContain("外部連携の候補を取得できません"); button(root, "ポリシーを作成").click(); input(root, "名前", "Review"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledWith(expect.objectContaining({ rule: "ApprovalRequest" })); });
it("shows proposal inputs and accepts only proposal ID without replaying the proposed mutation", async () => { const state = fixture(); state.proposals = [{ id: "Z".repeat(43), sessionId, expiresAt: 1800000000, change: { kind: "policy_create", name: "Proposed", description: "", condition: { kind: "cli-session", sessionId }, permissionSetId: setId, rule: "ApprovalRequest", expiresAt: null, maxGrantDuration: 600 } }]; const { root, api } = await screen({ state }); expect(root.querySelector("mitomein-drawer")).toBeNull(); button(root.querySelector("[data-proposal-id]")!, "確認する").click(); expect(root.querySelector("mitomein-drawer")?.textContent).toContain("Proposed"); expect(root.textContent).toContain("期限なし"); expect(root.textContent).toContain(sessionId); button(root, "提案を承認").click(); await settle(); expect(api.mutate).toHaveBeenCalledExactlyOnceWith({ kind: "proposal_accept", proposalId: "Z".repeat(43) }); });
it.each(["proposal", "session"])("disables acceptance when %s expired", async target => { const state = fixture(); state.proposals = [{ id: "Z".repeat(43), sessionId, expiresAt: target === "proposal" ? 100 : 1800000000, change: { kind: "set_retire", id: setId } }]; if (target === "session") state.sessions[0]!.expiresAt = 100; const { root } = await screen({ state }); button(root.querySelector("[data-proposal-id]")!, "確認する").click(); expect(button(root, "提案を承認").disabled).toBe(true); });
it.each([400, 409, 503])("never automatically resends mutation after %i", async status => { const { root, api } = await screen({ mutate: vi.fn().mockRejectedValue(new ApiError(status)) }); button(root, "ポリシーを作成").click(); input(root, "名前", "Once"); submit(root); await settle(); expect(api.mutate).toHaveBeenCalledOnce(); if (status === 503) { expect(root.textContent).toContain("自動再送はしません"); expect(button(root, "ポリシーを作成").closest("fieldset")!.disabled).toBe(true); } button(root, "再取得").click(); await settle(); expect(api.mutate).toHaveBeenCalledOnce(); });
it.each([401, 403, 503])("handles management read failure %i without editable stale data", async status => { const { root, loggedOut, denied } = await screen({ failRead: status }); expect(root.querySelector("form")).toBeNull(); if (status === 401) expect(loggedOut).toHaveBeenCalledOnce(); if (status === 403) expect(denied).toHaveBeenCalledOnce(); });
it("keeps overview rows compact and reveals facts only on demand", async () => {
  const state = fixture(); state.policies = [policy()];
  const { root } = await screen({ state });
  const row = root.querySelector("[data-policy-id]")!;
  expect(row.querySelector(".summary-title")?.textContent).toBe("Daily");
  expect(row.querySelector("details")?.open).toBe(false);
  expect(row.querySelector("details")?.textContent).toContain(permission.operation);
  expect(root.textContent).not.toContain("有効なポリシーの権限は合算");
  button(row, "複製").click();
  const host = root.querySelector("mitomein-drawer")!;
  await host.updateComplete;
  expect(host.querySelector("form")).not.toBeNull();
  host.shadowRoot!.querySelector("dialog")!.dispatchEvent(new Event("cancel", { cancelable: true }));
  expect(root.querySelector("mitomein-drawer")).toBeNull();
  expect(root.querySelector("form")).toBeNull();
});
it("shows full revocation scope in a modal and prevents duplicate pending decisions", async () => {
  const state = fixture(); state.policies = [{ ...policy(), condition: { kind: "cli-session", sessionId } }];
  let finish!: () => void;
  const mutate = vi.fn(() => new Promise<void>(resolve => { finish = resolve; }));
  const { root } = await screen({ state, mutate });
  button(root, "取り消す").click();
  const dialog = root.querySelector("mitomein-drawer")!;
  expect(dialog.textContent).toContain(policyId);
  expect(dialog.textContent).toContain(sessionId);
  expect(dialog.textContent).toContain(permission.resource);
  expect(dialog.textContent).toContain(permission.operation);
  expect(dialog.textContent).toContain("期限なし");
  button(dialog, "確定する").click();
  expect(button(dialog, "確定する").disabled).toBe(true);
  await dialog.updateComplete;
  expect(button(dialog.shadowRoot!, "閉じる").disabled).toBe(true);
  dialog.shadowRoot!.querySelector("dialog")!.dispatchEvent(new Event("cancel", { cancelable: true }));
  expect(root.querySelector("mitomein-drawer")).toBe(dialog);
  button(dialog, "確定する").click();
  expect(mutate).toHaveBeenCalledOnce();
  finish(); await settle();
  expect(root.querySelector("mitomein-drawer")).toBeNull();
});
it("rechecks proposal expiry at the decision point without replaying an expired proposal", async () => {
  const state = fixture();
  state.proposals = [{ id: "Z".repeat(43), sessionId, expiresAt: state.now + 1, change: { kind: "set_retire", id: setId } }];
  const { root, api } = await screen({ state });
  button(root.querySelector("[data-proposal-id]")!, "確認する").click();
  const dialog = root.querySelector("mitomein-drawer")!;
  expect(dialog.textContent).toContain(permission.operation);
  const later = Date.now() + 2000; vi.spyOn(Date, "now").mockReturnValue(later);
  button(dialog, "提案を承認").click();
  expect(api.mutate).not.toHaveBeenCalled();
});
it("does not submit an editor detached by refresh", async () => { const { root, api } = await screen(); button(root, "ポリシーを作成").click(); input(root, "名前", "Stale"); const form = root.querySelector("form")!; button(root, "再取得").click(); await settle(); form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })); expect(api.mutate).not.toHaveBeenCalled(); });
