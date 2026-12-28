/// <reference types="node" />
// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createHostsApi, inspectPacket, type Challenge } from "../src/hyperv/api.js";
import { HostsPage } from "../src/hyperv/view.js";
import { strings as t } from "../src/hyperv/strings.js";
import { webcrypto } from "node:crypto";
const encode = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const challenge: Challenge = { challenge: "a".repeat(43), brokerOrigin: location.origin, issuedAt: Math.floor(Date.now() / 1000), expiresAt: Math.floor(Date.now() / 1000) + 300 };
// Synthetic uncompressed public point; packet preview does not verify a signature or TPM report.
const packet = { payload: encode(new TextEncoder().encode(JSON.stringify(["mitomein-hyperv-host-registration-v1", challenge.brokerOrigin, challenge.challenge, challenge.issuedAt, challenge.expiresAt, encode(new Uint8Array([4, ...Array(64).fill(0)])), []]))), signature: encode(new Uint8Array(64)) };
const fingerprint = "59ef1a5a00f35b1a722da56ca70b52a721f33998634d4fa4259301f170f7b6bd";
const host = { id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", fingerprint, createdAt: challenge.issuedAt, revokedAt: null };
let root: HTMLDivElement, dispose = () => {};
beforeEach(() => {
  Object.defineProperty(globalThis.crypto, "subtle", { configurable: true, value: webcrypto.subtle });
  Object.defineProperty(HTMLDialogElement.prototype, "showModal", { configurable: true, value: function (this: HTMLDialogElement) { this.open = true; } });
  Object.defineProperty(HTMLDialogElement.prototype, "close", { configurable: true, value: function (this: HTMLDialogElement) { this.open = false; } });
});
afterEach(() => { dispose(); root?.remove(); });
function mount(transport: typeof fetch) {
  root = document.createElement("div"); document.body.append(root); const login = vi.fn();
  dispose = render(() => <HostsPage api={createHostsApi(transport)} onLoggedOut={login} />, root); return login;
}
function click(text: string, scope: ParentNode = root) { const button = Array.from(scope.querySelectorAll("button")).find(element => element.textContent === text)!; button.click(); return button; }
function input(element: HTMLInputElement | HTMLTextAreaElement, value: string) { element.value = value; element.dispatchEvent(new Event("input", { bubbles: true })); }
it("hashes the raw public point and rejects a different challenge or origin", async () => {
  expect((await inspectPacket(JSON.stringify(packet), challenge)).fingerprint).toBe(fingerprint);
  await expect(inspectPacket(JSON.stringify(packet), { ...challenge, challenge: "b".repeat(43) })).rejects.toThrow();
  await expect(inspectPacket(JSON.stringify(packet), { ...challenge, brokerOrigin: "https://other.test" })).rejects.toThrow();
});
it("requires independent all-digit input and consent, clears both when packet changes, and does not replay a lost registration", async () => {
  const transport = vi.fn(async (url: unknown, init?: RequestInit) => {
    if (String(url).endsWith("/challenges")) return Response.json(challenge, { status: 201 });
    if (init?.method === "POST") throw Error("lost");
    return Response.json({ hosts: [] });
  });
  mount(transport); await vi.waitFor(() => expect(root.textContent).toContain(t.empty)); click(t.add);
  await vi.waitFor(() => expect(root.querySelectorAll("textarea")).toHaveLength(2));
  const drawer = root.querySelector("mitomein-drawer")!;
  input(drawer.querySelectorAll("textarea")[1]!, JSON.stringify(packet)); click(t.inspect, drawer);
  await vi.waitFor(() => expect(drawer.textContent).toContain(fingerprint));
  let expected = drawer.querySelector('input:not([type="checkbox"])') as HTMLInputElement;
  expect(expected.value).toBe(""); expect((drawer.querySelector('[type="checkbox"]') as HTMLInputElement).checked).toBe(false);
  expect(click(t.add, drawer).disabled).toBe(true);
  input(expected, "b".repeat(64)); expect(click(t.add, drawer).disabled).toBe(true);
  input(expected, fingerprint); (drawer.querySelector('[type="checkbox"]') as HTMLInputElement).click();
  input(drawer.querySelectorAll("textarea")[1]!, JSON.stringify(packet) + " ");
  expect(drawer.querySelector("input")).toBeNull(); click(t.inspect, drawer);
  await vi.waitFor(() => expect(drawer.querySelector("input")).not.toBeNull());
  expected = drawer.querySelector('input:not([type="checkbox"])') as HTMLInputElement;
  expect(expected.value).toBe(""); expect((drawer.querySelector('[type="checkbox"]') as HTMLInputElement).checked).toBe(false);
  input(expected, fingerprint); (drawer.querySelector('[type="checkbox"]') as HTMLInputElement).click(); click(t.add, drawer);
  await vi.waitFor(() => expect(root.textContent).toContain(t.uncertain));
  expect(transport.mock.calls.filter(call => call[1]?.method === "POST")).toHaveLength(2);
  const posts = transport.mock.calls.filter(call => call[1]?.method === "POST");
  expect(JSON.parse(posts[0]![1]!.body as string)).toEqual({});
  expect(JSON.parse(posts[1]![1]!.body as string)).toEqual({ ...packet, fingerprint, confirmedPhysicalTpm: true });
});
it("requires explicit removal consent for the full ID and handles conflicts without retry", async () => {
  const transport = vi.fn(async (_url: unknown, init?: RequestInit) => init?.method === "POST" ? new Response(null, { status: 409 }) : Response.json({ hosts: [host] }));
  mount(transport); await vi.waitFor(() => expect(root.querySelector("li")).not.toBeNull()); click(t.remove);
  const drawer = root.querySelector("mitomein-drawer")!;
  expect(drawer.textContent).toContain(host.id); expect(drawer.textContent).toContain(t.tokens); expect(click(t.confirmRemove, drawer).disabled).toBe(true);
  (drawer.querySelector('[type="checkbox"]') as HTMLInputElement).click(); click(t.confirmRemove, drawer);
  await vi.waitFor(() => expect(root.textContent).toContain(t.uncertain));
  expect(transport.mock.calls.filter(call => call[1]?.method === "POST")).toHaveLength(1);
  expect(JSON.parse(transport.mock.calls.find(call => call[1]?.method === "POST")![1]!.body as string)).toEqual({ id: host.id, confirmed: true });
});
it("rejects malformed lists and mismatched removal responses and returns to login on 401", async () => {
  await expect(createHostsApi(async () => Response.json({ hosts: [host, host] })).read()).rejects.toThrow();
  await expect(createHostsApi(async () => Response.json({ id: "different", revoked: true }, { status: 201 })).remove(host.id)).rejects.toThrow();
  const login = mount(async () => new Response(null, { status: 401 })); await vi.waitFor(() => expect(login).toHaveBeenCalledOnce());
});
