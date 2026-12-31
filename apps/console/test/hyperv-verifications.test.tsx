// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createVerificationsApi } from "../src/hyperv/verifications-api.js";
import { verificationStrings as t } from "../src/hyperv/verifications-strings.js";
import { VerificationsDrawer } from "../src/hyperv/verifications-view.js";

const base = "/v1/console/hyperv/verifications";
// Far from this device's clock, so a deadline taken from the wrong clock is visible.
const now = Math.floor(Date.now() / 1000) - 86400;
const row = { id: "v".repeat(43), host: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", guest: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", vm: "vm-1", osUser: "1001", workload: "agent",
  organizationId: 20, repositoryId: 30, createdAt: now - 10, expiresAt: now + 500 };
const other = { ...row, id: "w".repeat(43), workload: "other" };
const credential = { id: "key", type: "public-key" };
let root: HTMLDivElement, dispose = () => {};
const get = vi.fn<(options: CredentialRequestOptions) => Promise<unknown>>();

beforeEach(() => {
  HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  HTMLDialogElement.prototype.close = function () { this.open = false; };
  class Key {
    static parseCreationOptionsFromJSON = (value: unknown) => value;
    static parseRequestOptionsFromJSON = (value: unknown) => value;
    toJSON() { return credential; }
  }
  vi.stubGlobal("PublicKeyCredential", Key);
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { get, create: vi.fn() } });
  get.mockReset().mockImplementation(async () => new Key());
});
afterEach(() => { dispose(); root?.remove(); vi.unstubAllGlobals(); Reflect.deleteProperty(navigator, "credentials"); });

function mount(options: { challenge?: () => Response; confirm?: () => Response; expiresAt?: number } = {}) {
  const calls: [string, unknown][] = [], login = vi.fn();
  const transport: typeof fetch = async (url, init) => {
    const path = String(url).slice(base.length);
    calls.push([path, init?.method === "POST" ? JSON.parse(init.body as string) : null]);
    if (path === "/challenges") return options.challenge?.() ?? Response.json({ id: row.id, fingerprint: "a".repeat(64), options: { challenge: "AA" }, expiresAt: options.expiresAt ?? row.expiresAt });
    if (path === "/confirmations") return options.confirm?.() ?? Response.json({ id: row.id, acceptedAt: now + 5, validUntil: now + 86000 });
    return Response.json({ now, verifications: [row, other] });
  };
  root = document.createElement("div"); document.body.append(root);
  dispose = render(() => <VerificationsDrawer api={createVerificationsApi(transport)} onClose={() => {}} onLoggedOut={login} />, root);
  return { calls, login };
}
const button = (text: string) => Array.from(root.querySelectorAll("button")).find(element => element.textContent === text);
const status = () => root.querySelector("[role=status]")!.textContent;
async function press(text: string) { await vi.waitFor(() => expect(button(text)?.disabled).toBe(false)); button(text)!.click(); }

it("asks the device only after the Human chooses a request and then starts the check", async () => {
  const { calls } = mount();
  await vi.waitFor(() => expect(button(t.select)).toBeDefined());
  expect(calls).toEqual([["", null]]);
  await press(t.select);
  await vi.waitFor(() => expect(button(t.confirm)?.disabled).toBe(false));
  expect(root.textContent).toContain(row.workload);
  expect(root.textContent).not.toContain(other.workload);
  for (const note of t.notes) expect(root.textContent).toContain(note);
  expect(get).not.toHaveBeenCalled();
  expect(calls.slice(1)).toEqual([["/challenges", { id: row.id }]]);
  await press(t.confirm);
  await vi.waitFor(() => expect(calls).toHaveLength(4));
  expect(get).toHaveBeenCalledTimes(1);
  expect(calls.slice(2)).toEqual([["/confirmations", { id: row.id, credential }], ["", null]]);
  expect(status()).toContain("本人確認を記録しました");
});
it.each([[409, t.refused], [503, t.uncertain]])("rereads the list without resending or claiming success after %i", async (code, expected) => {
  const { calls } = mount({ confirm: () => new Response(null, { status: code }) });
  await press(t.select); await press(t.confirm);
  await vi.waitFor(() => expect(button(t.select)).toBeDefined());
  expect(status()).toBe(expected);
  expect(calls.map(([path]) => path)).toEqual(["", "/challenges", "/confirmations", ""]);
});
it("does not accept a period longer than 24 hours as a result", async () => {
  mount({ confirm: () => Response.json({ id: row.id, acceptedAt: now, validUntil: now + 86401 }) });
  await press(t.select); await press(t.confirm);
  await vi.waitFor(() => expect(status()).toBe(t.uncertain));
});
it("sends nothing when the device check stops, and waits for another explicit press", async () => {
  get.mockRejectedValueOnce(new DOMException("", "NotAllowedError"));
  const { calls } = mount();
  await press(t.select); await press(t.confirm);
  await vi.waitFor(() => expect(status()).toBe(t.getStopped));
  expect(calls.map(([path]) => path)).toEqual(["", "/challenges"]);
  expect(get).toHaveBeenCalledTimes(1);
  expect(button(t.confirm)!.disabled).toBe(false);
});
it("does not start the check after the deadline on the Broker's clock", async () => {
  mount({ expiresAt: now });
  await press(t.select);
  await vi.waitFor(() => expect(root.textContent).toContain(t.expired));
  expect(button(t.confirm)!.disabled).toBe(true);
});
it("stops the device check and sends nothing once the drawer is gone", async () => {
  let signal: AbortSignal | undefined, finish = (_: unknown) => {};
  get.mockImplementation(options => { signal = options.signal; return new Promise(resolve => { finish = resolve; }); });
  const { calls } = mount();
  await press(t.select); await press(t.confirm);
  await vi.waitFor(() => expect(signal).toBeDefined());
  dispose(); dispose = () => {};
  expect(signal!.aborted).toBe(true);
  finish(Reflect.construct(PublicKeyCredential, []));
  await new Promise(resolve => setTimeout(resolve));
  expect(calls.map(([path]) => path)).toEqual(["", "/challenges"]);
});
it("returns to login when the session has ended", async () => {
  const { login } = mount({ challenge: () => new Response(null, { status: 401 }) });
  await press(t.select);
  await vi.waitFor(() => expect(login).toHaveBeenCalledOnce());
});
