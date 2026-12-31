/// <reference types="node" />
// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createHostsApi, inspectPacket, type Challenge } from "../src/hyperv/api.js";
import { HostsPage } from "../src/hyperv/view.js";
import { strings as t } from "../src/hyperv/strings.js";
import { createGuestsApi } from "../src/hyperv/guests-api.js";
import { GuestsPage } from "../src/hyperv/guests-view.js";
import { createVerificationsApi } from "../src/hyperv/verifications-api.js";
import { guestStrings as g } from "../src/hyperv/guests-strings.js";
import { createPermitsApi } from "../src/hyperv/permits-api.js";
import { createGithubApi } from "../src/github/api.js";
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
it("registers exactly the guest target the Human fixed, saw in full, and confirmed", async () => {
  const parent = { ...host, id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", fingerprint: "b".repeat(64) };
  const target = { host: parent.id, vm: "synthetic-vm", uid: 1001, workload: "synthetic-workload", thumbprint: encode(new Uint8Array(32).fill(7)) };
  // Synthetic packets: only the Broker verifies signatures.
  const pop = { payload: encode(new Uint8Array(8)), signature: encode(new Uint8Array(3309)), uid: target.uid, thumbprint: target.thumbprint };
  const observation = { payload: encode(new Uint8Array(8)), signature: encode(new Uint8Array(64)) };
  const issued = { ...challenge, challenge: encode(new Uint8Array(32)) };
  const posts: { url: string; body: unknown }[] = [];
  const transport = async (url: unknown, init?: RequestInit) => {
    if (init?.method !== "POST") return Response.json(String(url).endsWith("/hosts") ? { hosts: [host, parent] } : { guests: [] });
    posts.push({ url: String(url), body: JSON.parse(init.body as string) });
    return Response.json(String(url).endsWith("/challenges") ? issued : { id: "cccccccc-cccc-cccc-cccc-cccccccccccc" }, { status: 201 });
  };
  root = document.createElement("div"); document.body.append(root);
  dispose = render(() => <GuestsPage api={createGuestsApi(transport)} hostsApi={createHostsApi(transport)} permitsApi={createPermitsApi(transport)} verificationsApi={createVerificationsApi(transport)} githubApi={createGithubApi(transport)} onLoggedOut={() => {}} />, root);
  await vi.waitFor(() => expect(root.textContent).toContain(g.empty)); click(g.add);
  const drawer = root.querySelector("mitomein-drawer")!, select = drawer.querySelector("select")!;
  select.value = target.host; select.dispatchEvent(new Event("change", { bubbles: true }));
  [target.vm, String(target.uid), target.workload, target.thumbprint].forEach((value, index) => input(drawer.querySelectorAll("input")[index]!, value));
  click(g.prepare, drawer);
  await vi.waitFor(() => expect(drawer.querySelector("section")).not.toBeNull());
  expect(Array.from(drawer.querySelectorAll("section code"), code => code.textContent)).toEqual([target.host, parent.fingerprint, target.vm, String(target.uid), target.workload, target.thumbprint]);
  input(drawer.querySelectorAll("textarea")[1]!, JSON.stringify(pop)); input(drawer.querySelectorAll("textarea")[2]!, JSON.stringify(observation));
  expect(click(g.add, drawer).disabled).toBe(true); expect(posts).toHaveLength(1);
  (drawer.querySelector('[type="checkbox"]') as HTMLInputElement).click(); click(g.add, drawer);
  await vi.waitFor(() => expect(root.textContent).toContain(g.registered));
  const { challenge: nonce, issuedAt, expiresAt } = issued;
  expect(posts).toEqual([
    { url: "/v1/console/hyperv/guests/challenges", body: target },
    { url: "/v1/console/hyperv/guests", body: { target, challenge: nonce, issuedAt, expiresAt, pop, observation, confirmed: true } },
  ]);
});
it("rejects malformed lists and mismatched removal responses and returns to login on 401", async () => {
  await expect(createHostsApi(async () => Response.json({ hosts: [host, host] })).read()).rejects.toThrow();
  await expect(createHostsApi(async () => Response.json({ id: "different", revoked: true }, { status: 200 })).remove(host.id)).rejects.toThrow();
  const login = mount(async () => new Response(null, { status: 401 })); await vi.waitFor(() => expect(login).toHaveBeenCalledOnce());
});
