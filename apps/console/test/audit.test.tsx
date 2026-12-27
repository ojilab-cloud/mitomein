// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { AuditTrail } from "../src/audit/view.js";
import { validateAudit } from "../src/audit/model.js";

const id = "a".repeat(43);
const audit = {
  request: { id, contentHash: "hash", workload: "workload", delegator: "human", recipient: "workload", intent: "旧申請",
    environment: "自己申告", github: null, capabilities: [], createdAt: 10, state: "pending", resolvedAt: null },
  decision: { id: "decision", status: "failed", outcome: null, reason: "effectiveCapabilities", evaluatedAt: 11 },
  policies: [], approval: null, resolution: null, grant: null, issuances: [], authorityEvidence: "not_recorded",
};
const root = document.createElement("div");
let dispose = () => {};
afterEach(() => { dispose(); root.remove(); root.replaceChildren(); });
function open() { const details = root.querySelector("details")!; details.open = true; details.dispatchEvent(new Event("toggle")); }
function mount(transport: typeof fetch) {
  const loggedOut = vi.fn(); document.body.append(root);
  dispose = render(() => <AuditTrail id={id} kind="request" onLoggedOut={loggedOut} transport={transport} />, root);
  return loggedOut;
}
it("loads history only on disclosure and distinguishes failed evaluation from Deny", async () => {
  const transport = vi.fn(async () => Response.json(audit)); mount(transport);
  expect(transport).not.toHaveBeenCalled(); open();
  await vi.waitFor(() => expect(root.textContent).toContain("評価失敗（Deny ではありません）"));
  expect(root.textContent).toContain("現在の権限や Policy から補完していません");
  expect(root.textContent).toContain("Grant は記録されていません");
  expect(transport).toHaveBeenCalledWith(`/v1/console/requests/${id}/audit`, expect.objectContaining({ cache: "no-store", credentials: "same-origin", redirect: "error" }));
  open(); expect(transport).toHaveBeenCalledOnce();
});
it("rejects extra secret fields, wrong targets and unconfirmed success", () => {
  expect(() => validateAudit({ ...audit, cookie: "secret" }, id, "request")).toThrow();
  expect(() => validateAudit(audit, "wrong", "request")).toThrow();
  expect(() => validateAudit({ ...audit, decision: { ...audit.decision, status: "evaluated" } }, id, "request")).toThrow();
  expect(() => validateAudit({ ...audit, grant: { id: "grant", expiresAt: 200, maxIssuances: 1, revokedAt: null } }, id, "request")).toThrow();
});
it("does not show a failed fetch as an empty or successful history and retries explicitly", async () => {
  const transport = vi.fn().mockResolvedValueOnce(new Response(null, { status: 503 })).mockResolvedValueOnce(Response.json(audit));
  mount(transport); open();
  await vi.waitFor(() => expect(root.textContent).toContain("履歴を確認できませんでした"));
  root.querySelector("button")!.click();
  await vi.waitFor(() => expect(root.textContent).toContain("旧申請"));
  expect(transport).toHaveBeenCalledTimes(2);
});
it("invalidates a browser session on 401 but ignores responses after unmount", async () => {
  const loggedOut = mount(async () => new Response(null, { status: 401 })); open();
  await vi.waitFor(() => expect(loggedOut).toHaveBeenCalledOnce()); dispose();
  const pending = Promise.withResolvers<Response>(); const staleLogout = mount(() => pending.promise); open(); dispose();
  pending.resolve(new Response(null, { status: 401 })); await new Promise(resolve => setTimeout(resolve, 0));
  expect(staleLogout).not.toHaveBeenCalled();
});
