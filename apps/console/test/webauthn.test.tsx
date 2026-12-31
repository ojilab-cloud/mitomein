// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createWebauthnApi, type CredentialJSON } from "../src/webauthn/api.js";
import { strings as t } from "../src/webauthn/strings.js";
import { WebauthnPage } from "../src/webauthn/view.js";

const base = "/v1/console/webauthn/registrations";
const fingerprint = "a".repeat(64);
const row = { id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", fingerprint, createdAt: 1700000000, revokedAt: null };
let root: HTMLDivElement, dispose = () => {};
beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
});
afterEach(() => { dispose(); root?.remove(); history.replaceState(null, "", "/"); });
function mount(transport: typeof fetch) {
  root = document.createElement("div"); document.body.append(root);
  const navigate = vi.fn();
  dispose = render(() => <WebauthnPage api={createWebauthnApi(transport)} onLoggedOut={() => {}} navigate={navigate} />, root);
  return navigate;
}
const button = (text: string) => Array.from(root.querySelectorAll("button")).find(element => element.textContent === text)!;

const authorize = (authorizeUrl: string) => createWebauthnApi(async () => Response.json({ authorizeUrl, fingerprint, expiresAt: 1700000300 }))
  .authorize("attempt", {} as CredentialJSON);
it("accepts only Google's authorization endpoint as the destination", async () => {
  const valid = "https://accounts.google.com/o/oauth2/v2/auth?state=x";
  expect((await authorize(valid)).authorizeUrl).toBe(valid);
  for (const invalid of ["https://accounts.google.com.evil.test/o/oauth2/v2/auth", "http://accounts.google.com/o/oauth2/v2/auth",
    "https://user@accounts.google.com/o/oauth2/v2/auth", "https://accounts.google.com/logout?continue=https://evil.test", "javascript:alert(1)"]) {
    await expect(authorize(invalid)).rejects.toThrow();
  }
});
it("shows the pending key without confirming it or leaving the page", async () => {
  const transport = vi.fn<typeof fetch>(async (_url, init) => Response.json(init?.method === "POST"
    ? { id: "pending", fingerprint, options: { challenge: "AA" }, expiresAt: Math.floor(Date.now() / 1000) + 300 } : { registrations: [] }));
  const navigate = mount(transport);
  await vi.waitFor(() => expect(button(t.confirm)).toBeDefined());
  expect(root.textContent).toContain(fingerprint);
  expect(transport.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([[base, "GET"], [`${base}/challenges`, "POST"]]);
  expect(navigate).not.toHaveBeenCalled();
});
it.each([[409, true], [200, false]])("uses the failed-authorization mark only as a notice that yields to the Broker's answer (%i)", async (status, shown) => {
  history.replaceState(null, "", "/webauthn?authorization=failed");
  const transport = vi.fn<typeof fetch>(async (_url, init) => init?.method !== "POST" ? Response.json({ registrations: [] })
    : status === 409 ? new Response(null, { status })
    : Response.json({ id: "pending", fingerprint, options: { challenge: "AA" }, expiresAt: Math.floor(Date.now() / 1000) + 300 }));
  mount(transport);
  await vi.waitFor(() => expect(root.querySelector("h2")).not.toBeNull());
  expect(root.querySelector("[role=status]")!.textContent!.includes(t.authorizationFailed)).toBe(shown);
  expect(location.pathname + location.search).toBe("/webauthn");
  expect(transport.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([[base, "GET"], [`${base}/challenges`, "POST"]]);
});
it.each([[409, t.refused], [503, t.uncertain]])("offers only consented removal for a current key and does not resend after %i", async (status, expected) => {
  const transport = vi.fn<typeof fetch>(async (_url, init) => init?.method === "POST" ? new Response(null, { status }) : Response.json({ registrations: [row] }));
  mount(transport);
  await vi.waitFor(() => expect(button(t.remove)).toBeDefined());
  expect(root.textContent).not.toContain(t.start);
  button(t.remove).click();
  expect(button(t.confirmRemove).disabled).toBe(true);
  root.querySelector<HTMLInputElement>('[type="checkbox"]')!.click(); button(t.confirmRemove).click();
  await vi.waitFor(() => expect(root.textContent).toContain(expected));
  const posts = transport.mock.calls.filter(([, init]) => init?.method === "POST");
  expect(posts.map(([url, init]) => [url, JSON.parse(init!.body as string)])).toEqual([[`${base}/removals`, { id: row.id, confirmed: true }]]);
  expect(root.textContent).not.toContain(t.removed);
});
