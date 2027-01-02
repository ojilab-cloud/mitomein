// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { Activity, createActivityApi } from "../src/Activity.js";

const id = "a".repeat(43);
const home = { now: 100, requests: [{ id, intent: "更新", state: "pending", createdAt: 80, approvalExpiresAt: 150 }],
  tokens: { count: 1, uncertain: 2, nextExpiry: 200 } };
const token = { id, requestId: id, intent: "更新", repositoryIds: [12345], permissions: { contents: "write" },
  issuedAt: 90, expiresAt: 200, status: "active" };
const root = document.createElement("div");
let dispose = () => {};
afterEach(() => { dispose(); root.remove(); vi.useRealTimers(); });
function mount(page: "home" | "tokens", transport: typeof fetch) {
  document.body.append(root);
  const login = vi.fn();
  dispose = render(() => <Activity page={page} api={createActivityApi(transport)} onLoggedOut={login} />, root);
  return login;
}
it("links a pending request without expanding scope or loading token details", async () => {
  const transport = vi.fn(async () => Response.json(home));
  mount("home", transport);
  await vi.waitFor(() => expect(root.querySelector("li")?.textContent).toContain("承認待ち"));
  expect(root.querySelector(`a[href='/#request=${id}']`)?.textContent).toBe("更新");
  expect(root.querySelector('a[href="/tokens"]')).not.toBeNull();
  expect(transport).toHaveBeenCalledOnce();
});
it("removes an expired decision from the open overview without a user refresh", async () => {
  vi.useFakeTimers();
  const transport = vi.fn().mockResolvedValueOnce(Response.json(home))
    .mockResolvedValueOnce(Response.json({ ...home, now: 150, requests: [] }));
  mount("home", transport);
  await vi.advanceTimersByTimeAsync(49000);
  expect(root.querySelector("li")?.textContent).toContain("更新");
  await vi.advanceTimersByTimeAsync(1000);
  expect(root.textContent).toContain("承認待ちはありません");
  expect(root.querySelector(`a[href='/#request=${id}']`)).toBeNull();
});
it("separates possible issuance from confirmed delivery and keeps scope in collapsed details", async () => {
  const grounds = [{ issuer: "delegation-authority", delegationId: "delegation-1", requestId: id, policyId: "policy-1", approvalRequired: true,
    permission: { rprv: "github", resource: "github:repository:900", operation: "github:contents:read" } }];
  const issued = { kind: "issuance", id: "b", issuedAt: 90, status: "uncertain", expiresAt: null, grounds };
  mount("tokens", async () => Response.json({ now: 100, tokens: [token, issued] }));
  await vi.waitFor(() => expect(root.querySelectorAll(".summary-list > li > details")).toHaveLength(2));
  expect(root.querySelector("details[open]")).toBeNull();
  expect(root.querySelector("summary")?.textContent).not.toContain("12345");
  expect(root.textContent).toContain("12345");
  expect(root.textContent).toContain("要確認");
  expect(root.textContent).toContain("github:repository:900");
  expect(root.textContent).toContain("policy-1");
  expect(root.textContent).toContain("委譲時の本人の個別承認記録なし（未確認）");
});
it("does not render a truncated or invalid summary as an empty account", async () => {
  mount("home", async () => Response.json({ ...home, requests: Array(6).fill(home.requests[0]) }));
  await vi.waitFor(() => expect(root.textContent).toContain("取得できません"));
  expect(root.querySelector("li")).toBeNull();
});
it("discards an unauthorized response after navigation", async () => {
  const pending = Promise.withResolvers<Response>();
  const login = mount("tokens", () => pending.promise);
  dispose(); pending.resolve(new Response(null, { status: 401 }));
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(login).not.toHaveBeenCalled();
});
