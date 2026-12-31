/// <reference types="node" />
// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createGithubApi } from "../src/github/api.js";
import type { Guest } from "../src/hyperv/guests-api.js";
import { createPermitsApi } from "../src/hyperv/permits-api.js";
import { permitStrings as t } from "../src/hyperv/permits-strings.js";
import { PermitsDrawer } from "../src/hyperv/permits-view.js";

const now = Math.floor(Date.now() / 1000);
// Far from this device's clock, so a deadline taken from the wrong clock is visible.
const brokerNow = now - 86400, limits = { maxDurationSeconds: 1800, maxTtl: 900, maxActive: 1 };
const guest: Guest = { id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", host: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", vm: "vm", uid: "1001", workload: "agent",
  thumbprint: "A".repeat(43), createdAt: now - 100, revokedAt: null, hostRevokedAt: null };
const permit = { id: "p".repeat(43), host: guest.host, guest: guest.id, organizationId: 20, installationId: 10, repositoryId: 30, bindingId: "binding", githubUserId: 40,
  validFrom: now - 50, validUntil: now + 5000, maxTtl: 600, revokedAt: null, state: "active", confirmation: "explicit-direct-read-permit-v1", maxIssuances: null };
const organization = { installationId: 10, accountId: 20, accountLogin: "org", suspended: false, removed: false, binding: { id: "binding", boundAt: now - 100 } };
let root: HTMLDivElement, dispose = () => {};
beforeEach(() => {
  Object.defineProperty(HTMLDialogElement.prototype, "showModal", { configurable: true, value: function (this: HTMLDialogElement) { this.open = true; } });
  Object.defineProperty(HTMLDialogElement.prototype, "close", { configurable: true, value: function (this: HTMLDialogElement) { this.open = false; } });
});
afterEach(() => { dispose(); root?.remove(); });

function mount(options: { permits?: unknown[]; list?: (read: number) => object; guest?: Guest; resolve?: () => Response; installations?: unknown[]; mutate?: (body: Record<string, unknown>) => Response } = {}) {
  const targets: unknown[] = [], posts: { url: string; body: Record<string, unknown> }[] = []; let reads = 0;
  const login = vi.fn();
  const transport: typeof fetch = async (url, init) => {
    if (init?.method === "POST") {
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      if (String(url).endsWith("/targets")) { targets.push(body); return (options.resolve ?? found)(); }
      posts.push({ url: String(url), body });
      if (!options.mutate) throw Error("lost");
      return options.mutate(body);
    }
    if (String(url).endsWith("/installations")) return Response.json({ installUrl: null, installations: options.installations ?? [organization] });
    reads++;
    return Response.json({ now: brokerNow, limits, permits: options.permits ?? [], ...options.list?.(reads) });
  };
  root = document.createElement("div"); document.body.append(root);
  dispose = render(() => <PermitsDrawer guest={options.guest ?? guest} api={createPermitsApi(transport)} githubApi={createGithubApi(transport)}
    onClose={() => {}} onLoggedOut={login} />, root);
  return { posts, targets, login, reads: () => reads };
}
const button = (text: string) => Array.from(root.querySelectorAll("button")).find(b => b.textContent === text);
const input = (selector: string, value: string) => { const e = root.querySelector<HTMLInputElement>(selector)!; e.value = value; e.dispatchEvent(new Event("input", { bubbles: true })); };
const check = () => root.querySelector<HTMLInputElement>('[type="checkbox"]')!.click();
const target = { organizationId: 20, organizationLogin: "org", installationId: 10, repositoryId: 30, repositoryName: "repo", private: true, bindingId: "binding", githubUserId: 40 };
const found = () => Response.json(target);
async function fill() {
  await vi.waitFor(() => expect(button(t.create)).toBeDefined()); button(t.create)!.click();
  await vi.waitFor(() => expect(root.querySelector("select")).not.toBeNull());
  const select = root.querySelector("select")!; select.value = "10"; select.dispatchEvent(new Event("change", { bubbles: true }));
  input('[name="repository"]', "30"); input('[name="period"]', "1800"); input('[name="max-ttl"]', "900");
}

it("lists only this guest's permits and withdraws exactly the confirmed one without claiming token revocation", async () => {
  const other = { ...permit, id: "q".repeat(43), guest: "cccccccc-cccc-cccc-cccc-cccccccccccc", repositoryId: 99 };
  const { posts, reads } = mount({ permits: [permit, other], mutate: body => Response.json({ id: body.permitId, revoked: true, tokenRevocation: "unconfirmed" }) });
  await vi.waitFor(() => expect(root.querySelectorAll("li")).toHaveLength(1));
  button(t.withdraw)!.click();
  expect(root.textContent).toContain(permit.id); expect(root.textContent).toContain(t.tokens);
  expect(button(t.confirmWithdraw)!.disabled).toBe(true);
  check(); button(t.confirmWithdraw)!.click();
  await vi.waitFor(() => expect(root.textContent).toContain(t.withdrawn));
  await vi.waitFor(() => expect(reads()).toBe(2));
  expect(posts).toEqual([{ url: "/v1/console/hyperv/permits/withdrawals", body: { confirmation: "explicit-direct-permit-withdrawal-v1", permitId: permit.id } }]);
});
it("sends once the target the Human saw, and rereads instead of resending when the response is lost", async () => {
  // The Broker's time moves on while the Human fills in the form.
  const { posts, targets, reads } = mount({ list: read => ({ now: brokerNow + (read > 1 ? 5 : 0) }) }); await fill();
  expect(button(t.review)!.disabled).toBe(true); expect(targets).toEqual([]);
  button(t.resolve)!.click(); await vi.waitFor(() => expect(button(t.review)!.disabled).toBe(false));
  expect(targets).toEqual([{ organizationId: 20, installationId: 10, repositoryId: 30 }]);
  button(t.review)!.click(); await vi.waitFor(() => expect(root.querySelector('[type="checkbox"]')).not.toBeNull());
  const shown = Array.from(root.querySelectorAll("dd"), e => e.textContent);
  for (const value of [guest.id, guest.host, "repo", "30", "org", "20", "10", "binding", "40", t.attempts(1)]) expect(shown).toContain(value);
  // Every statement needs its own consent, in any order.
  const boxes = Array.from(root.querySelectorAll<HTMLInputElement>('[type="checkbox"]'));
  expect(boxes.map(b => [b.closest("label")!.textContent, b.checked])).toEqual(t.consents.map(label => [label, false]));
  for (const box of boxes) {
    for (const other of boxes) if (other !== box) other.click();
    expect(button(t.create)!.disabled).toBe(true);
    for (const other of boxes) if (other !== box) other.click();
  }
  for (const box of boxes) box.click();
  const submit = button(t.create)!; submit.click(); submit.click();
  await vi.waitFor(() => expect(root.textContent).toContain(t.uncertain)); await vi.waitFor(() => expect(reads()).toBe(3));
  expect(posts).toHaveLength(1);
  const { permitId, ...body } = posts[0]!.body;
  expect(Buffer.from(permitId as string, "base64url")).toHaveLength(32); expect(shown).toContain(permitId); expect(root.textContent).toContain(permitId);
  expect(posts[0]!.url).toBe("/v1/console/hyperv/permits");
  expect(body).toEqual({ confirmation: "explicit-direct-iat-issuance-v2", maxIssuances: 1, host: guest.host, guest: guest.id, organizationId: 20, installationId: 10,
    repositoryId: 30, bindingId: "binding", githubUserId: 40, validUntil: brokerNow + 1805, maxTtl: 900 });
});
it.each<[string, () => Response, string]>([
  ["refused", () => new Response(null, { status: 409 }), t.unresolved],
  ["unavailable", () => new Response(null, { status: 503 }), t.resolveFailed],
  ["lost response", () => { throw Error("lost"); }, t.resolveFailed],
  ["another repository", () => Response.json({ ...target, repositoryId: 31 }), t.resolveFailed],
  ["no name", () => Response.json({ ...target, repositoryName: "" }), t.resolveFailed],
])("cannot create for an unconfirmed repository, and blames the input only when the Broker refused it: %s", async (_name, resolve, expected) => {
  mount({ resolve }); await fill(); button(t.resolve)!.click();
  await vi.waitFor(() => expect(root.textContent).toContain(expected)); expect(button(t.review)!.disabled).toBe(true);
  expect(root.textContent).not.toContain(expected === t.unresolved ? t.resolveFailed : t.unresolved);
});
it("discards a confirmed repository when its ID or organization changes", async () => {
  const { targets } = mount(); await fill(); button(t.resolve)!.click();
  await vi.waitFor(() => expect(button(t.review)!.disabled).toBe(false));
  input('[name="repository"]', "31"); expect(button(t.review)!.disabled).toBe(true); expect(targets).toHaveLength(1);
  button(t.resolve)!.click(); await vi.waitFor(() => expect(root.textContent).toContain(t.resolveFailed));
  input('[name="repository"]', "30"); button(t.resolve)!.click(); await vi.waitFor(() => expect(button(t.review)!.disabled).toBe(false));
  root.querySelector("select")!.dispatchEvent(new Event("change", { bubbles: true })); expect(button(t.review)!.disabled).toBe(true);
});
it("does not proceed for a repository the Broker did not confirm as private", async () => {
  mount({ resolve: () => Response.json({ ...target, private: false }) }); await fill(); button(t.resolve)!.click();
  await vi.waitFor(() => expect(root.textContent).toContain(t.privateOnly)); expect(button(t.review)!.disabled).toBe(true);
});
it("tells a permit that allows issuance from an earlier one that never does", async () => {
  mount({ permits: [permit, { ...permit, id: "q".repeat(43), confirmation: "explicit-direct-iat-issuance-v2", maxIssuances: 1 }] });
  await vi.waitFor(() => expect(root.querySelectorAll("li")).toHaveLength(2));
  const [earlier, issuable] = Array.from(root.querySelectorAll("li"), row => Array.from(row.querySelectorAll("dd"), e => e.textContent));
  expect(earlier).toContain(t.notIssuable); expect(issuable).toContain(t.issuable); expect(issuable).toContain(t.attempts(1));
});
it("offers no unlinked or stopped organization", async () => {
  mount({ installations: [{ ...organization, binding: null }, { ...organization, suspended: true }, { ...organization, removed: true }] });
  await vi.waitFor(() => expect(button(t.create)).toBeDefined()); button(t.create)!.click();
  await vi.waitFor(() => expect(root.textContent).toContain(t.noOrganizations));
});
it("blocks creation without a live registration, but still allows withdrawal", async () => {
  mount({ permits: [{ ...permit, state: "invalidated" }], guest: { ...guest, hostRevokedAt: now } });
  await vi.waitFor(() => expect(root.textContent).toContain(t.guestUnavailable)); expect(button(t.create)).toBeUndefined(); expect(button(t.withdraw)).toBeDefined();
});
it("blocks a second permit in the instance and names the guest that holds the first", async () => {
  mount({ permits: [{ ...permit, guest: "cccccccc-cccc-cccc-cccc-cccccccccccc" }] });
  await vi.waitFor(() => expect(root.textContent).toContain(t.activeLimit(1)));
  expect(root.textContent).toContain(t.activeElsewhere); expect(root.textContent).toContain("cccccccc-cccc-cccc-cccc-cccccccccccc");
  expect(button(t.create)).toBeUndefined(); expect(button(t.withdraw)).toBeUndefined();
});
it("allows only withdrawal when the Broker reports no limits", async () => {
  mount({ permits: [permit], list: () => ({ limits: null }) });
  await vi.waitFor(() => expect(root.textContent).toContain(t.limitsUnavailable)); expect(button(t.create)).toBeUndefined(); expect(button(t.withdraw)).toBeDefined();
});
it("rechecks the limits and active permits before showing the confirmation", async () => {
  const { posts } = mount({ list: read => read === 2 ? { limits: { ...limits, maxDurationSeconds: 60 } } : read > 2 ? { permits: [permit] } : {} }); await fill();
  button(t.resolve)!.click(); await vi.waitFor(() => expect(button(t.review)!.disabled).toBe(false));
  input('[name="period"]', "1801"); root.querySelector("form")!.dispatchEvent(new Event("submit", { cancelable: true })); expect(root.textContent).toContain(t.invalid);
  input('[name="period"]', "1800"); button(t.review)!.click(); await vi.waitFor(() => expect(root.textContent).toContain(t.periodInput(60)));
  expect(root.textContent).toContain(t.invalid); expect(root.querySelector('[type="checkbox"]')).toBeNull();
  input('[name="period"]', "60"); button(t.review)!.click(); await vi.waitFor(() => expect(root.textContent).toContain(t.activeLimit(1)));
  expect(root.querySelector('[type="checkbox"]')).toBeNull(); expect(posts).toEqual([]);
});
it.each<[string, () => Response, string]>([
  ["400", () => new Response(null, { status: 400 }), t.refused], ["403", () => new Response(null, { status: 403 }), t.refused], ["409", () => new Response(null, { status: 409 }), t.refused],
  ["503", () => new Response(null, { status: 503 }), t.uncertain], ["a malformed success", () => Response.json({ revoked: true }), t.uncertain],
])("tells a refusal from an unknown outcome and rereads once: %s", async (_name, mutate, expected) => {
  const { posts, reads } = mount({ permits: [permit], mutate });
  await vi.waitFor(() => expect(button(t.withdraw)).toBeDefined()); button(t.withdraw)!.click(); check(); button(t.confirmWithdraw)!.click();
  await vi.waitFor(() => expect(root.textContent).toContain(expected)); await vi.waitFor(() => expect(reads()).toBe(2));
  expect(root.textContent).not.toContain(expected === t.refused ? t.uncertain : t.refused); expect(posts).toHaveLength(1);
});
it("does not show a malformed list as an empty one, and returns to login on 401", async () => {
  mount({ permits: [{ ...permit, state: "unknown" }] }); await vi.waitFor(() => expect(root.textContent).toContain(t.failed)); expect(root.textContent).not.toContain(t.empty);
  dispose(); root.remove();
  const { login } = mount({ permits: [permit], mutate: () => new Response(null, { status: 401 }) });
  await vi.waitFor(() => expect(button(t.withdraw)).toBeDefined()); button(t.withdraw)!.click(); check(); button(t.confirmWithdraw)!.click();
  await vi.waitFor(() => expect(login).toHaveBeenCalledOnce());
});
