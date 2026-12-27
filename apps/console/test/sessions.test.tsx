// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createSessionsApi } from "../src/sessions/api.js";
import { SessionsPage } from "../src/sessions/view.js";
const sessions = [{ id: "a".repeat(43), label: "same terminal", expiresAt: 2000000000 }, { id: "b".repeat(43), label: "same terminal", expiresAt: 2000000001 }];
let root: HTMLDivElement, dispose = () => {};
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, "showModal", { configurable: true, value: function (this: HTMLDialogElement) { this.open = true; } });
  Object.defineProperty(HTMLDialogElement.prototype, "close", { configurable: true, value: function (this: HTMLDialogElement) { this.open = false; } });
});
afterEach(() => { dispose(); root?.remove(); });
function mount(transport: typeof fetch) {
  root = document.createElement("div"); document.body.append(root);
  const login = vi.fn();
  dispose = render(() => <SessionsPage api={createSessionsApi(transport)} onLoggedOut={login} />, root);
  return login;
}
it("requires explicit Drawer confirmation for the full ID and keeps the same-name session", async () => {
  const transport = vi.fn(async (_url: unknown, init?: RequestInit) => init?.method === "POST"
    ? Response.json({ sessionId: sessions[0]!.id, sessionRevoked: true, tokenRevocation: "unconfirmed" })
    : Response.json({ sessions: transport.mock.calls.some(call => call[1]?.method === "POST") ? [sessions[1]] : sessions }));
  mount(transport);
  await vi.waitFor(() => expect(root.querySelectorAll("li")).toHaveLength(2));
  expect(root.querySelector("summary")?.textContent).not.toContain(sessions[0]!.id);
  (root.querySelector("details button") as HTMLButtonElement).click();
  const drawer = root.querySelector("mitomein-drawer")!;
  expect(drawer.textContent).toContain(sessions[0]!.id);
  expect(drawer.textContent).toContain("GitHub トークン");
  expect(transport).toHaveBeenCalledOnce();
  (drawer.querySelector("button") as HTMLButtonElement).click();
  await vi.waitFor(() => expect(root.querySelectorAll("li")).toHaveLength(1));
  expect(root.querySelector("li")?.textContent).toContain(sessions[1]!.id);
  expect(root.textContent).toContain("失効は未確認");
  expect(JSON.parse(transport.mock.calls.find(call => call[1]?.method === "POST")![1]!.body as string)).toEqual({ sessionId: sessions[0]!.id });
});
it("never claims success or retries a lost revocation response automatically", async () => {
  const transport = vi.fn(async (_url: unknown, init?: RequestInit) => { if (init?.method === "POST") throw Error("lost"); return Response.json({ sessions }); });
  mount(transport);
  await vi.waitFor(() => expect(root.querySelectorAll("li")).toHaveLength(2));
  (root.querySelector("details button") as HTMLButtonElement).click();
  (root.querySelector("mitomein-drawer button") as HTMLButtonElement).click();
  await vi.waitFor(() => expect(root.textContent).toContain("失効結果を確認できません"));
  expect(transport).toHaveBeenCalledTimes(2);
  expect(root.textContent).not.toContain("セッションを失効しました");
});
it("rejects a mismatched mutation response and malformed list", async () => {
  await expect(createSessionsApi(async () => Response.json({ sessions: [sessions[0], sessions[0]] })).read()).rejects.toThrow();
  await expect(createSessionsApi(async () => Response.json({ sessionId: sessions[1]!.id, sessionRevoked: true, tokenRevocation: "unconfirmed" })).revoke(sessions[0]!.id)).rejects.toThrow();
});
it("switches to login on a 401", async () => {
  const login = mount(async () => new Response(null, { status: 401 }));
  await vi.waitFor(() => expect(login).toHaveBeenCalledOnce());
});
