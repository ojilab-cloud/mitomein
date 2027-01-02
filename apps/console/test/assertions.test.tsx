// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createAssertionsApi } from "../src/assertions/api.js";
import { AssertionApplicationsPage, AssertionPoliciesPage, AssertionReviewPage } from "../src/assertions/view.js";

const id = "a".repeat(43), other = "b".repeat(43), policyId = "p".repeat(43), reviewHash = "h".repeat(43);
const act = { sessionId: "console-1", at: 150 };
const permission = { rprv: "rprv", resource: "repository", operation: "admin" };
const policy = { id: policyId, condition: { kind: "cli" }, audiences: ["verifier"], permissions: [permission], conditions: [], rule: "ApprovalRequest", validUntil: null, confirmed: act, withdrawn: null as typeof act | null };
const application = (changes: object = {}, content: object = {}) => ({ content: { id, receivedAt: 100, expiresAt: 300, audience: "verifier",
  verified: { method: "cli", principal: "workload", bindingId: "binding", keyThumbprint: "thumb", delegator: "alice" }, declared: { applicationId: "chosen", intent: "release" },
  requests: [{ permission, conditions: [], policy: { id: policyId, rule: "ApprovalRequest", validUntil: null } }], ...content },
  reviewHash, state: "pending", decision: null as object | null, policyWithdrawals: [null], ...changes });

let root: HTMLDivElement, dispose = () => {};
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, "showModal", { configurable: true, value(this: HTMLDialogElement) { this.open = true; } });
  Object.defineProperty(HTMLDialogElement.prototype, "close", { configurable: true, value(this: HTMLDialogElement) { this.open = false; } });
});
afterEach(() => { dispose(); root?.remove(); });
type Page = "policies" | "pending" | "history" | "review";
function mount(page: Page, get: (path: string) => unknown, post: (path: string, body: unknown) => Response | Promise<Response> = () => { throw Error("unexpected"); }) {
  const sent: [string, unknown][] = [], read: string[] = [], onLoggedOut = vi.fn();
  const api = createAssertionsApi(async (input, init) => {
    const path = String(input).replace("/v1/console/assertions/", "");
    if (init?.method !== "POST") { read.push(path); const value = get(path); return value instanceof Response ? value : Response.json(value); }
    const body: unknown = JSON.parse(String(init.body));
    sent.push([path, body]);
    return post(path, body);
  });
  const sessions = { read: async () => [{ id: "cli-1", label: "terminal", expiresAt: 2000 }], revoke: async () => {} };
  const installation = (accountLogin: string, state: object = {}) => ({ installationId: 1, accountId: 456, accountLogin, suspended: false, removed: false, binding: { id: `${accountLogin}-binding`, boundAt: 1 }, ...state });
  const github = { installations: async () => ({ installUrl: null, installations: [installation("live"), installation("suspended", { suspended: true }),
    installation("removed", { removed: true }), installation("unbound", { binding: null })] }) };
  root = document.createElement("div"); document.body.append(root);
  dispose = render(() => page === "policies" ? <AssertionPoliciesPage api={api} sessions={sessions} github={github} onLoggedOut={onLoggedOut} />
    : page === "review" ? <AssertionReviewPage api={api} id={id} onLoggedOut={onLoggedOut} />
      : <AssertionApplicationsPage api={api} list={page} onLoggedOut={onLoggedOut} />, root);
  return { sent, read, onLoggedOut };
}
const find = (name: string) => [...root.querySelectorAll("button")].find(node => (node.getAttribute("aria-label") ?? node.textContent) === name);
const press = async (name: string) => { await vi.waitFor(() => expect(find(name)?.disabled, name).toBe(false)); find(name)!.click(); };
const shows = (text: string) => vi.waitFor(() => expect(root.textContent).toContain(text));

it("keeps what was declared apart from what was verified, and shows what the approval covers", async () => {
  const claim = '<img src=x> Broker が確認した主体';
  // The applicant chooses the expiry: it must not be able to break the page.
  mount("review", () => ({ now: 200, application: application({}, { expiresAt: Number.MAX_SAFE_INTEGER, declared: { applicationId: claim, intent: claim } }) }));
  await shows("この申請だけ");
  const holding = [...root.querySelectorAll("article > section")].filter(section => section.textContent!.includes(claim));
  expect(holding.map(section => section.querySelector("h2")!.textContent)).toEqual(["Workload の自己申告（未検証）"]);
  expect(root.querySelector("img")).toBeNull();
  for (const text of ["workload", "alice", "thumb", "rprv", "repository", "admin", policyId, "検証者の受理期限", `Unix ${Number.MAX_SAFE_INTEGER}`]) expect(root.textContent).toContain(text);
});

it("sends one decision on what was shown, then shows the Broker's record of it", async () => {
  let decided = false;
  const { sent, read } = mount("review", () => ({ now: 200, application: decided ? application({ state: "approved", decision: { outcome: "approved", ...act, withdrawn: null } }) : application() }),
    () => { decided = true; return Response.json({ id, outcome: "approved", decidedAt: 200 }); });
  await vi.waitFor(() => expect(find("この申請を承認")).toBeDefined());
  const button = find("この申請を承認")!;
  button.click(); button.click(); find("拒否")?.click();
  await shows("console-1");
  button.click();
  expect(sent).toEqual([[`applications/${id}/decision`, { action: "approve", reviewHash }]]);
  expect(read).toHaveLength(2);
  expect(find("この申請を承認")).toBeUndefined();
});

it("tells why nothing was recorded, and leaves a rejection possible", async () => {
  mount("review", () => ({ now: 200, application: application({ policyWithdrawals: [act] }) }), () => Response.json({ reason: "basis_changed" }, { status: 409 }));
  await press("この申請を承認");
  await shows("承認を記録していません");
  expect(find("拒否")!.disabled).toBe(false);
});

it.each([["lost", () => { throw Error("lost"); }], ["an outage", () => new Response(null, { status: 503 })],
  ["another target", () => Response.json({ id: other, outcome: "approved", decidedAt: 200 })]] as const)("claims nothing and sends nothing again after %s", async (_name, post) => {
  const { sent, read } = mount("review", () => ({ now: 200, application: application() }), post);
  await press("この申請を承認");
  await shows("結果を確認できません");
  expect(find("この申請を承認")).toBeUndefined();
  expect([sent.length, read.length]).toEqual([1, 1]);
  await press("再取得");
  await vi.waitFor(() => expect(find("この申請を承認")).toBeDefined());
  expect(sent).toHaveLength(1);
});

it("withdraws an approval and a policy only after the effect was shown", async () => {
  const made = { state: "approved", decision: { outcome: "approved", ...act, withdrawn: null } };
  const approval = mount("review", () => ({ now: 200, application: application(made) }), () => Response.json({ id, withdrawnAt: 200 }));
  await press("個別承認を撤回");
  await shows("元の委譲規則は残ります");
  expect(approval.sent).toEqual([]);
  await press("撤回を確定");
  await shows("記録しました");
  expect(approval.sent).toEqual([[`applications/${id}/withdrawal`, {}]]);
  dispose(); root.remove();
  const { sent } = mount("policies", () => ({ now: 200, policies: [policy, { ...policy, id: other, withdrawn: act }] }), () => Response.json({ id: policyId, withdrawnAt: 200 }));
  await vi.waitFor(() => expect([...root.querySelectorAll(".status-chip")].map(node => node.textContent)).toEqual(["有効", "撤回済み"]));
  await press("委譲規則を撤回");
  await shows("この規則に依存するすべての申請");
  await press("撤回を確定");
  await shows("記録しました");
  expect(sent).toEqual([[`policies/${policyId}/withdrawal`, {}]]);
});

it("confirms exactly what the form shows, and keeps the input when it is refused", async () => {
  let status = 400;
  const { sent } = mount("policies", () => ({ now: 200, policies: [] }), () => status === 400 ? new Response(null, { status }) : Response.json({ id: policyId }, { status }));
  await press("委譲規則を作成");
  const all = (name: string) => [...root.querySelectorAll<HTMLInputElement>(`input[name="${name}"]`)];
  const fill = (name: string, ...values: string[]) => { expect(all(name)).toHaveLength(values.length); all(name).forEach((input, i) => { input.value = values[i]!; }); };
  for (const label of ["権限", "権限", "適用条件", "適用条件"]) await press(`追加: ${label}`);
  fill("audience", " verifier ");
  fill("rprv", "r1", "r2", "r3"); fill("resource", "s1", "s2", "s3"); fill("operation", "o1", "o2", "o3");
  fill("conditionType", "t1", "t2"); fill("conditionValue", "v1", "");
  await press("削除: 権限 2"); await press("削除: 適用条件 1");
  const select = root.querySelector<HTMLSelectElement>('select[name="condition"]')!;
  select.value = "cli-session"; select.dispatchEvent(new Event("change", { bubbles: true }));
  await vi.waitFor(() => expect(root.querySelector('option[value="cli-1"]')).not.toBeNull());
  root.querySelector<HTMLSelectElement>('select[name="sessionId"]')!.value = "cli-1";
  await press("作成して承認");
  await shows("入力を確認してください");
  expect(all("rprv").map(input => input.value)).toEqual(["r1", "r3"]);
  status = 201;
  await press("作成して承認");
  await shows("記録しました");
  const body = { condition: { kind: "cli-session", sessionId: "cli-1" }, audiences: [" verifier "], permissions: [{ rprv: "r1", resource: "s1", operation: "o1" }, { rprv: "r3", resource: "s3", operation: "o3" }],
    conditions: [{ type: "t2", value: "" }], rule: "ApprovalRequest", validUntil: null };
  expect(sent).toEqual([["policies", body], ["policies", body]]);
});

it("composes a GitHub rule for one repository, binding and CLI session, and never sends an incomplete one", async () => {
  const { sent } = mount("policies", () => ({ now: 200, policies: [] }), () => Response.json({ id: policyId }, { status: 201 }));
  await press("GitHub の読み取り規則を作成");
  await vi.waitFor(() => expect(root.querySelectorAll('select[name="bindingId"] option, select[name="sessionId"] option')).toHaveLength(4));
  const field = (name: string) => root.querySelector<HTMLInputElement | HTMLSelectElement>(`[name="${name}"]`)!;
  const set = (name: string, value: string) => { field(name).value = value; for (const type of ["input", "change"]) field(name).dispatchEvent(new Event(type, { bubbles: true })); };
  // Only usable bindings are offered, and none is chosen for the delegator.
  expect([...field("bindingId").querySelectorAll("option")].map(option => option.value)).toEqual(["", "live-binding"]);
  expect([field("bindingId").value, field("sessionId").value]).toEqual(["", ""]);
  // Dispatched directly, so that the browser's own validation is not what stops it.
  const submit = () => root.querySelector("form")!.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  const complete = { bindingId: "live-binding", repositoryId: "42", sessionId: "cli-1" };
  for (const [name, value] of Object.entries(complete)) set(name, value);
  for (const [name, bad] of [["bindingId", ""], ["sessionId", ""], ...["", "0", "042", "1e3", "-1", "owner/repo", "42 ", "9007199254740992"].map(value => ["repositoryId", value])] as [keyof typeof complete, string][]) {
    set(name, bad); submit(); set(name, complete[name]);
  }
  set("validUntil", "1969-01-01T00:00:00"); submit(); set("validUntil", "");
  expect(sent).toEqual([]);
  const shown = root.querySelector("form section")!.textContent;
  for (const text of ["cli-1", `${location.origin}/v1/credentials`, "github:repository:42", "github:contents:read", "github:metadata:read", "live-binding", "申請ごとに承認", "1 時間"]) expect(shown).toContain(text);
  await press("作成して承認");
  await shows("記録しました");
  expect(sent).toEqual([["policies", { condition: { kind: "cli-session", sessionId: "cli-1" }, audiences: [`${location.origin}/v1/credentials`],
    permissions: [{ rprv: "github", resource: "github:repository:42", operation: "github:contents:read" }, { rprv: "github", resource: "github:repository:42", operation: "github:metadata:read" }],
    conditions: [{ type: "github:installation-binding", value: "live-binding" }], rule: "ApprovalRequest", validUntil: null }]]);
});

it("reads the history page by page and links to the internal id", async () => {
  const next = `100.${id}`;
  const { read } = mount("history", path => path.includes("before") ? { now: 200, applications: [application({ state: "expired" }, { id: other })], next: null }
    : { now: 200, applications: [application()], next });
  await vi.waitFor(() => expect(root.querySelector("a")?.getAttribute("href")).toBe(`/#assertion-request=${id}`));
  await press("次のページ");
  await vi.waitFor(() => expect(root.querySelector("a")?.getAttribute("href")).toBe(`/#assertion-request=${other}`));
  expect(read).toEqual(["applications/history", `applications/history?before=${next}`]);
  expect(find("次のページ")).toBeUndefined();
});

it.each([["a state the decision contradicts", { state: "approved" }], ["a withdrawal without its request", { policyWithdrawals: [null, null] }], ["an unknown member", { extra: 1 }]])(
  "shows nothing to decide for %s", async (_name, changes) => {
    mount("review", () => ({ now: 200, application: application(changes) }));
    await shows("最新の状態を確認できません");
    expect(find("この申請を承認")).toBeUndefined();
  });

it("shows nothing of another application, and turns to login on a 401", async () => {
  mount("review", () => ({ now: 200, application: application({}, { id: other }) }));
  await shows("最新の状態を確認できません");
  dispose(); root.remove();
  const { onLoggedOut } = mount("pending", () => new Response(null, { status: 401 }));
  await vi.waitFor(() => expect(onLoggedOut).toHaveBeenCalledOnce());
});
