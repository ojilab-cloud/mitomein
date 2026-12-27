// @vitest-environment jsdom
import { afterEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createSignal } from "solid-js";
import { PresetManagement, PresetPicker } from "../src/presets/view.js";
import type { Catalog, Change } from "../src/presets/model.js";
import type { AuthorityState } from "../src/authority/model.js";

const catalog: Catalog = { presets: [{ provider: "github", name: "writer", version: 2, builtin: false, permissions: ["contents:read", "contents:write"] }], proposals: [{ provider: "github", name: "workflow-only", baseVersion: 0, permissions: ["workflows:write"] }], permissions: [
  { name: "contents", resource: "repository", level: "write", levels: ["read", "write"], mandatory: false },
  { name: "workflows", resource: "repository", level: "write", levels: ["write"], mandatory: true },
] };
const state: AuthorityState = { administratorId: "owner", now: 1, humans: [{ id: "human", issuer: "issuer", subject: "subject" }], administrators: [], delegations: [], approvals: [], actions: [], policies: [] };
let dispose: (() => void) | undefined;
afterEach(() => { dispose?.(); document.body.replaceChildren(); });
function root(): HTMLElement { const node = document.createElement("main"); document.body.append(node); return node; }
function button(root: HTMLElement, title: string): HTMLButtonElement { const result = [...root.querySelectorAll("button")].find(row => row.textContent === title); if (!result) throw new Error(`Missing button: ${title}`); return result; }
function field(root: HTMLElement, label: string): HTMLInputElement | HTMLSelectElement { const result = [...root.querySelectorAll("label")].find(row => row.firstChild?.textContent === label)?.querySelector("input,select"); if (!result) throw new Error(`Missing field: ${label}`); return result as HTMLInputElement; }
async function settle(): Promise<void> { for (let i = 0; i < 20; i++) await Promise.resolve(); }

it("applies a frozen set only to the draft and restricts organization targets to linked IDs", () => {
  const host = root(); const add = vi.fn(); dispose = render(() => <PresetPicker catalog={catalog} resources={[{ resource: "github:organization:88", label: "org (88)" }]} add={add}/>, host);
  const target = field(host, "Permission Set 対象"); target.value = "repositories"; target.dispatchEvent(new Event("change"));
  field(host, "Permission Set 効果").value = "Permit"; button(host, "Permission Set を下書きに追加").click();
  expect(add).toHaveBeenCalledExactlyOnceWith(catalog.presets[0], "github:repositories:88", "Permit");
  field(host, "Permission Set 組織").value = "unlinked"; button(host, "Permission Set を下書きに追加").click(); expect(add).toHaveBeenCalledTimes(1);
  expect(host.textContent).toContain("連携済みの組織を確認してください");
});

it("does not offer Permit for a set requiring individual approval", () => {
  const host = root(); const add = vi.fn(); const value: Catalog = { ...catalog, presets: [{ ...catalog.presets[0]!, permissions: ["workflows:write"] }] };
  dispose = render(() => <PresetPicker catalog={value} resources={[]} add={add}/>, host);
  const effect = field(host, "Permission Set 効果") as HTMLSelectElement;
  expect([...effect.options].map(row => row.value)).toEqual(["Deny", "RequireApproval"]);
  field(host, "Permission Set 対象 ID").value = "42"; effect.value = "Permit"; button(host, "Permission Set を下書きに追加").click(); expect(add).not.toHaveBeenCalled();
});

it("retains preset form inputs through unrelated state updates and submits once while pending", async () => {
  const host = root(); let finish!: () => void; const save = vi.fn<(change: Change) => Promise<void>>().mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const [current, setCurrent] = createSignal(state); dispose = render(() => <PresetManagement catalog={catalog} state={current()} valid={() => true} save={save}/>, host);
  button(host, "writer を複製").click(); const name = field(host, "Permission Set 名"); name.value = "team-writer"; setCurrent({ ...state, now: 2 });
  expect(field(host, "Permission Set 名")).toBe(name); expect(name.value).toBe("team-writer"); const submit = button(host, "Permission Set を保存"); submit.click(); submit.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  expect(save).toHaveBeenCalledExactlyOnceWith({ provider: "github", name: "team-writer", baseVersion: 0, permissions: ["contents:read", "contents:write"] });
  dispose?.(); finish(); await settle(); submit.dispatchEvent(new MouseEvent("click", { bubbles: true })); expect(save).toHaveBeenCalledTimes(1);
});

it("keeps a rejected save editable without automatically replaying the POST", async () => {
  const host = root(); const save = vi.fn().mockRejectedValue(new Error("競合: 再取得してください")); dispose = render(() => <PresetManagement catalog={catalog} state={state} valid={() => true} save={save}/>, host);
  button(host, "writer を更新").click(); button(host, "Permission Set を保存").click(); await settle();
  expect(save).toHaveBeenCalledTimes(1); expect(field(host, "Permission Set 名").value).toBe("writer"); expect(host.textContent).toContain("競合");
});

it("requires explicit confirmation for deletion and CLI proposals", async () => {
  const host = root(); const save = vi.fn().mockResolvedValue(undefined); dispose = render(() => <PresetManagement catalog={catalog} state={state} valid={() => true} save={save}/>, host);
  button(host, "writer を削除").click(); expect(save).not.toHaveBeenCalled(); button(host, "Permission Set の削除を確定").click(); await settle();
  expect(save).toHaveBeenLastCalledWith({ provider: "github", name: "writer", baseVersion: 2, permissions: [] });
  button(host, "提案 1 を確認").click(); expect(save).toHaveBeenCalledTimes(1); button(host, "Permission Set を保存").click(); await settle(); expect(save).toHaveBeenLastCalledWith(catalog.proposals[0]);
});
