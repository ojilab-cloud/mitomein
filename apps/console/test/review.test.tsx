// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createConsoleApi } from "../src/requests/api.js";
import { RequestList, RequestPage } from "../src/requests/pages.js";
import { application, id, other, policyId, reviewHash } from "./fixtures.js";

const act = { sessionId: "console-1", at: 150 };

let root: HTMLDivElement, dispose = () => {};
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, "showModal", { configurable: true, value(this: HTMLDialogElement) { this.open = true; } });
  Object.defineProperty(HTMLDialogElement.prototype, "close", { configurable: true, value(this: HTMLDialogElement) { this.open = false; } });
});
afterEach(() => { dispose(); root?.remove(); });
type Page = "pending" | "resolved" | "review";
function mount(page: Page, get: (path: string) => unknown, post: (path: string, body: unknown) => Response | Promise<Response> = () => { throw Error("unexpected"); }) {
  const sent: [string, unknown][] = [], read: string[] = [], onLoggedOut = vi.fn();
  const api = createConsoleApi(async (input, init) => {
    const path = String(input).replace("/v1/console/", "");
    if (init?.method !== "POST") { read.push(path); const value = get(path); return value instanceof Response ? value : Response.json(value); }
    const body: unknown = JSON.parse(String(init.body));
    sent.push([path, body]);
    return post(path, body);
  });
  root = document.createElement("div"); document.body.append(root);
  dispose = render(() => page === "review" ? <RequestPage api={api} id={id} onState={vi.fn()} onLoggedOut={onLoggedOut} />
    : <RequestList api={api} state={page} onLoggedOut={onLoggedOut} />, root);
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
  expect(sent).toEqual([[`requests/${id}/decision`, { action: "approve", reviewHash }]]);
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

it("withdraws an approval only after the effect was shown", async () => {
  const made = { state: "approved", decision: { outcome: "approved", ...act, withdrawn: null } };
  const approval = mount("review", () => ({ now: 200, application: application(made) }), () => Response.json({ id, withdrawnAt: 200 }));
  await press("個別承認を撤回");
  await shows("元のポリシーは残ります");
  expect(approval.sent).toEqual([]);
  await press("撤回を確定");
  await shows("記録しました");
  expect(approval.sent).toEqual([[`requests/${id}/withdrawal`, {}]]);
});

it("reads the history page by page and links to the internal id", async () => {
  const next = `100.${id}`;
  const { read } = mount("resolved", path => path.includes("before") ? { now: 200, applications: [application({ state: "expired" }, { id: other })], next: null }
    : { now: 200, applications: [application()], next });
  await vi.waitFor(() => expect(root.querySelector("a")?.getAttribute("href")).toBe(`/#request=${id}`));
  await press("次のページ");
  await vi.waitFor(() => expect(root.querySelector("a")?.getAttribute("href")).toBe(`/#request=${other}`));
  expect(read).toEqual(["requests/history", `requests/history?before=${next}`]);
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
