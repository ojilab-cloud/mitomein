// @vitest-environment jsdom
import * as fc from "fast-check";
import { afterEach, expect, it, vi } from "vitest";
import { render } from "solid-js/web";
import { createSignal } from "solid-js";
import { ApiError, createConsoleApi, type ConsoleApi } from "../src/requests/api.js";
import { CliLoginPage, RequestList, RequestPage } from "../src/requests/pages.js";
import { fixture } from "./fixtures.js";

const cliDetail = () => ({ label: "ssh-host", initiatorIp: "192.0.2.1", initiatorCountry: "JP", createdAt: 100, expiresAt: 9999999999, sessionLifetimeSeconds: 3600 });
function api(): ConsoleApi {
  return { cliLogin: vi.fn().mockResolvedValue(cliDetail()), decideCliLogin: vi.fn().mockResolvedValue("approved"), session: vi.fn().mockResolvedValue(true), list: vi.fn().mockResolvedValue({ requests: [fixture()], nextCursor: null }), detail: vi.fn().mockResolvedValue(fixture()), decide: vi.fn().mockResolvedValue("saved"), logout: vi.fn().mockResolvedValue(undefined) };
}
const disposals: (() => void)[] = [];
afterEach(() => { for (const dispose of disposals.splice(0)) dispose(); document.body.replaceChildren(); });
async function settle(): Promise<void> { for (let i = 0; i < 30; i++) await Promise.resolve(); }
function mount(client = api(), page: "request" | "cli" | "pending" | "resolved" = "request", requestedHours?: number) {
  const root = document.createElement("div"); document.body.append(root);
  const onLoggedOut = vi.fn(); const onDone = vi.fn(); const onState = vi.fn();
  const dispose = render(() => page === "request" ? <RequestPage api={client} id="request-1" onLoggedOut={onLoggedOut} onState={onState} />
    : page === "cli" ? <CliLoginPage api={client} id="login-id" requestedHours={requestedHours} onLoggedOut={onLoggedOut} onDone={onDone} />
      : <RequestList api={client} state={page} onLoggedOut={onLoggedOut} />, root);
  disposals.push(dispose);
  return { root, client, dispose, onLoggedOut, onDone, onState };
}
function button(root: HTMLElement, text: string): HTMLButtonElement {
  const found = [...root.querySelectorAll("button")].find(node => node.textContent === text);
  if (!found) throw new Error(`Missing button: ${text}`);
  return found;
}
it("separates Broker authority, self reports, impacts and deadlines without inserting markup or retry keys", async () => {
  const client = api(); const detail = fixture(); detail.content.intent = '<img src=x onerror="alert(1)">';
  vi.mocked(client.detail).mockResolvedValue(detail);
  const { root } = mount(client); await settle();
  for (const label of [detail.content.intent, "Broker が確認した主体", "Workload の自己申告（未検証）", "Broker が確認した対象・実効権限", "承認期限", "Grant 期限", "取得後のトークン自体の最長有効期間", "3600 秒", "Deploy Key", "トークン失効後も続き得ます", "github:repository:30", "github:workflows:write", "発行済みトークンの早期失効保証なし", "利用先の鍵やアクセス権は残存し得る"]) expect(root.textContent).toContain(label);
  expect(root.querySelector("dialog")).toBeNull();
  const identity = [...root.querySelectorAll("details")].find(item => item.querySelector("summary")?.textContent === "識別情報");
  expect(identity?.open).toBe(false);
  expect(identity?.textContent).toContain(detail.contentHash);
  expect(root.querySelector("img")).toBeNull(); expect(root.textContent).not.toContain("retry-key-not-for-display"); expect(root.textContent).not.toContain("[object Object]");
});
it("keeps any self-report out of what the Broker verified and limits the approval to the reviewed request", async () => {
  const declared = "Workload の自己申告（未検証）";
  const show = async (intent: string, environment: string) => {
    const client = api(); const detail = fixture(); Object.assign(detail.content, { intent, environment });
    vi.mocked(client.detail).mockResolvedValue(detail);
    const { root, dispose } = mount(client); await settle();
    const sections = [...root.querySelectorAll("article > section")];
    const own = sections.filter(section => section.querySelector("h2")?.textContent === declared);
    const values = own.map(section => [...section.querySelectorAll("dd")].map(node => node.textContent));
    for (const section of own) section.remove();
    const rest = root.textContent; dispose(); root.remove();
    return { values, rest };
  };
  const { rest } = await show("目的", "環境");
  expect(rest).toContain("この申請だけ（別の申請には、同じ内容でも改めて承認が必要）");
  expect(rest).not.toContain("Assertion");
  const text = fc.oneof(fc.string({ minLength: 1, unit: "grapheme" }), fc.constantFrom(declared, "Broker が確認した主体", "</dd></section>"));
  await fc.assert(fc.asyncProperty(text, text, async (intent, environment) => {
    expect(await show(intent, environment)).toEqual({ values: [[intent, environment]], rest });
  }), { numRuns: 50 });
});
it.each(["pending", "resolved"] as const)("loads %s with standard request links and guarded pagination", async state => {
  const client = api(); vi.mocked(client.list).mockResolvedValueOnce({ requests: [fixture()], nextCursor: "next-cursor" }).mockResolvedValueOnce({ requests: [], nextCursor: null });
  const { root } = mount(client, state); await settle();
  expect(client.list).toHaveBeenCalledExactlyOnceWith(state);
  expect(root.querySelector("ul.summary-list a")?.getAttribute("href")).toBe("/#request=request-1");
  expect(root.querySelector("li.summary-row .status-chip")?.textContent).toBe("承認待ち");
  const next = button(root, "次のページ"); next.click(); await settle(); next.click();
  expect(client.list).toHaveBeenCalledTimes(2); expect(client.list).toHaveBeenLastCalledWith(state, "next-cursor");
  expect(root.textContent).toContain("該当する申請はありません。"); expect(root.textContent).not.toContain("Workflow を更新する");
});
it("refetches stale decisions, binds the displayed hash, and ignores duplicate and detached actions", async () => {
  const client = api(); vi.mocked(client.decide).mockResolvedValue("stale");
  const { root } = mount(client); await settle();
  const approve = button(root, "この申請を承認"); approve.click(); approve.click(); await settle(); approve.click();
  expect(client.decide).toHaveBeenCalledExactlyOnceWith("request-1", "approve", fixture().contentHash);
  expect(client.detail).toHaveBeenCalledTimes(2); expect(root.textContent).toContain("申請の状態が変わりました");
});
it("reads the final result after success without resending", async () => {
  const client = api(); vi.mocked(client.detail).mockResolvedValueOnce(fixture()).mockResolvedValueOnce({ ...fixture(), state: "approved", resolvedAt: 123 });
  const { root, onState } = mount(client); await settle(); button(root, "拒否").click(); await settle();
  expect(client.decide).toHaveBeenCalledExactlyOnceWith("request-1", "reject", fixture().contentHash);
  expect(client.detail).toHaveBeenCalledTimes(2); expect(onState).toHaveBeenLastCalledWith("resolved"); expect(root.textContent).toContain("承認済み"); expect(root.querySelector("button")).toBeNull();
});
it("removes the approval target after a lost POST response without retrying", async () => {
  const client = api(); vi.mocked(client.decide).mockRejectedValue(new Error("lost"));
  const { root } = mount(client); await settle(); const approve = button(root, "この申請を承認"); approve.click(); await settle(); approve.click();
  expect(client.decide).toHaveBeenCalledTimes(1); expect(root.textContent).toContain("最新の状態を確認できません"); expect(root.textContent).not.toContain("human-1"); expect(root.querySelector("article")).toBeNull();
});
it.each([{ ...fixture(), state: "rejected" as const, resolvedAt: 123 }, { ...fixture(), content: { ...fixture().content, approvalExpiresAt: 1 } }])("does not offer decisions for resolved or expired requests", async detail => {
  const client = api(); vi.mocked(client.detail).mockResolvedValue(detail); const { root } = mount(client); await settle(); expect(root.querySelector("button")).toBeNull();
});
it.each([null, ["approved"], [["approved"]], ["pending"], 123, {}, { toString: "approved" }].map(state => ({ state })))("does not display malformed request states: %j", async ({ state }) => {
  for (const resolvedAt of [null, 123]) {
    const transport = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ ...fixture(), state, resolvedAt }));
    const { root } = mount(createConsoleApi(transport)); await settle(); expect(root.querySelector("article")).toBeNull(); expect(root.textContent).not.toContain("human-1"); expect(root.textContent).toContain("最新の状態を確認できません");
  }
});
it("does not display a malformed content hash", async () => {
  const transport = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ ...fixture(), contentHash: null }));
  const { root } = mount(createConsoleApi(transport)); await settle(); expect(root.querySelector("article")).toBeNull();
});
it.each(["read", "decision"])("explains CLI 403 during %s and retries only the read", async phase => {
  const client = api(); if (phase === "read") vi.mocked(client.cliLogin).mockRejectedValueOnce(new ApiError(403)); else vi.mocked(client.decideCliLogin).mockRejectedValue(new ApiError(403));
  const { root } = mount(client, "cli"); await settle(); if (phase === "decision") { button(root, "CLI ログインを拒否").click(); await settle(); }
  expect(root.textContent).toContain("このインスタンスに登録した本人"); expect(root.textContent).not.toContain("委譲権限"); expect(root.textContent).not.toContain("最新の状態を確認できません");
  button(root, "CLI ログインを再取得").click(); await settle(); expect(client.cliLogin).toHaveBeenCalledTimes(2); expect(client.decideCliLogin).toHaveBeenCalledTimes(phase === "decision" ? 1 : 0);
});
it("shows only Broker CLI information, validates input, clears the code and keeps the final outcome", async () => {
  const { root, client, onDone } = mount(api(), "cli"); await settle();
  for (const text of ["ssh-host", "自己申告・未検証", "192.0.2.1", "JP", "開始時刻", "ログイン手続きの期限", "Workload Session の有効期間", "3600 秒"]) expect(root.textContent).toContain(text);
  for (const text of ["login-id", "承認しないでください", "追加の確認なし", "端末の同じアカウントで動くプロセス"]) expect(root.textContent).not.toContain(text);
  const input = root.querySelector("input")!; expect(input.closest("label")?.textContent).toBe("CLI 確認コード"); expect(input.getAttribute("autocapitalize")).toBe("characters");
  const approve = button(root, "CLI ログインを承認"); approve.click(); await settle(); expect(client.decideCliLogin).not.toHaveBeenCalled(); expect(root.textContent).toContain("確認コードが不正です（8 文字）");
  input.value = " abcd-1234 "; approve.click(); approve.click(); await settle(); approve.click();
  expect(client.decideCliLogin).toHaveBeenCalledExactlyOnceWith("login-id", { decision: "approve", confirmationCode: "ABCD-1234" }); expect(input.value).toBe(""); expect(client.cliLogin).toHaveBeenCalledTimes(1); expect(onDone).toHaveBeenCalledTimes(1); expect(root.textContent).toBe("CLI ログインを承認しました。");
});
it.each([1, 6, 24])("offers integer hours with a fresh 6-hour default and submits %i hours", async hours => {
  const client = api(); vi.mocked(client.cliLogin).mockResolvedValue({ ...cliDetail(), maxSessionHours: 24 });
  const { root } = mount(client, "cli"); await settle();
  const select = root.querySelector("select")!;
  expect(select.closest("label")?.textContent).toContain("ログインの有効期間");
  expect(select.value).toBe("6");
  expect([...select.options].map(option => Number(option.value))).toEqual(Array.from({ length: 24 }, (_, i) => i + 1));
  select.value = String(hours); select.dispatchEvent(new Event("change", { bubbles: true }));
  root.querySelector("input")!.value = "ABCD-1234";
  document.dispatchEvent(new Event("visibilitychange")); window.dispatchEvent(new Event("blur")); window.dispatchEvent(new Event("focus"));
  expect(select.value).toBe(String(hours)); expect(client.cliLogin).toHaveBeenCalledTimes(1);
  button(root, "CLI ログインを承認").click(); await settle();
  expect(client.decideCliLogin).toHaveBeenCalledExactlyOnceWith("login-id", { decision: "approve", confirmationCode: "ABCD-1234", sessionHours: hours });
});
it.each([24, 3, 0])("uses a CLI preference only as a bounded editable initial selection (ceiling %i)", async ceiling => {
  const client = api(); vi.mocked(client.cliLogin).mockResolvedValue({ ...cliDetail(), maxSessionHours: ceiling });
  const { root } = mount(client, "cli", 24); await settle();
  expect(root.textContent).toContain("CLI の希望：24 時間（初期選択のみ）");
  expect(client.decideCliLogin).not.toHaveBeenCalled();
  if (ceiling === 0) {
    expect(root.querySelector("select")).toBeNull();
    expect(root.textContent).toContain("この配備先では時間指定を利用できません");
    expect(root.textContent).toContain("3600 秒");
  } else {
    const select = root.querySelector("select")!;
    expect(select.value).toBe(String(ceiling));
    expect(root.textContent).toContain(`承認する有効期間：${ceiling} 時間`);
    if (ceiling < 24) expect(root.textContent).toContain("運用上限の 3 時間までに制限");
    select.value = "1"; select.dispatchEvent(new Event("change", { bubbles: true }));
    expect(root.textContent).toContain("承認する有効期間：1 時間");
  }
  root.querySelector("input")!.value = "ABCD-1234";
  button(root, "CLI ログインを承認").click(); await settle();
  expect(client.decideCliLogin).toHaveBeenCalledExactlyOnceWith("login-id", { decision: "approve", confirmationCode: "ABCD-1234", ...(ceiling === 0 ? {} : { sessionHours: 1 }) });
});
it.each([1, 2, 3, 4, 5])("bounds the omitted default to a %i-hour operational ceiling", async ceiling => {
  const client = api(); vi.mocked(client.cliLogin).mockResolvedValue({ ...cliDetail(), maxSessionHours: ceiling });
  const { root } = mount(client, "cli"); await settle();
  const select = root.querySelector("select")!;
  expect(select.value).toBe(String(ceiling));
  expect(select.selectedOptions[0]!.disabled).toBe(false);
  expect(root.textContent).not.toContain("CLI の希望");
  root.querySelector("input")!.value = "ABCD-1234";
  select.value = "6";
  button(root, "CLI ログインを承認").click(); await settle();
  expect(client.decideCliLogin).not.toHaveBeenCalled();
  select.value = String(ceiling);
  button(root, "CLI ログインを承認").click(); await settle();
  expect(client.decideCliLogin).toHaveBeenCalledExactlyOnceWith("login-id", { decision: "approve", confirmationCode: "ABCD-1234", sessionHours: ceiling });
});
it("disables hours above the Broker ceiling and denies without including a duration", async () => {
  const client = api(); vi.mocked(client.cliLogin).mockResolvedValue({ ...cliDetail(), maxSessionHours: 6 });
  vi.mocked(client.decideCliLogin).mockResolvedValue("denied");
  const { root } = mount(client, "cli"); await settle();
  expect([...root.querySelector("select")!.options].filter(option => !option.disabled).map(option => option.value)).toEqual(["1", "2", "3", "4", "5", "6"]);
  button(root, "CLI ログインを拒否").click(); await settle();
  expect(client.decideCliLogin).toHaveBeenCalledExactlyOnceWith("login-id", { decision: "deny" });
});
it("denies CLI login without a code", async () => {
  const client = api(); vi.mocked(client.decideCliLogin).mockResolvedValue("denied"); const { root, onDone } = mount(client, "cli"); await settle(); button(root, "CLI ログインを拒否").click(); await settle();
  expect(client.decideCliLogin).toHaveBeenCalledExactlyOnceWith("login-id", { decision: "deny" }); expect(root.textContent).toBe("CLI ログインを拒否しました。"); expect(onDone).toHaveBeenCalledTimes(1);
});
it.each(["incorrect", "stale"] as const)("refetches after CLI %s without resending and retains notice after 404", async result => {
  for (const unavailable of [false, true]) {
    const client = api(); vi.mocked(client.decideCliLogin).mockResolvedValue(result); if (unavailable) vi.mocked(client.cliLogin).mockResolvedValueOnce(cliDetail()).mockRejectedValueOnce(new ApiError(404));
    const { root, onDone } = mount(client, "cli"); await settle(); button(root, "CLI ログインを拒否").click(); await settle();
    expect(client.cliLogin).toHaveBeenCalledTimes(2); expect(client.decideCliLogin).toHaveBeenCalledTimes(1); expect(root.textContent).toContain(result === "incorrect" ? "確認コードが一致しません" : "別の判断が先に確定しました");
    if (unavailable) { expect(root.textContent).toContain("このログイン手続きは利用できません"); expect(onDone).toHaveBeenCalledTimes(1); expect(root.querySelector("input")).toBeNull(); }
  }
});
it("does not resend a CLI decision after a lost response", async () => {
  const client = api(); vi.mocked(client.decideCliLogin).mockRejectedValue(new Error("lost")); const { root } = mount(client, "cli"); await settle(); const deny = button(root, "CLI ログインを拒否"); deny.click(); await settle(); deny.click();
  expect(client.decideCliLogin).toHaveBeenCalledTimes(1); expect(root.textContent).toContain("最新の状態を確認できません"); expect(root.textContent).not.toContain("ssh-host");
});
it.each(["expired", "missing"])("clears an invalid CLI locator for %s and offers no decisions", async invalid => {
  const client = api(); if (invalid === "missing") vi.mocked(client.cliLogin).mockRejectedValue(new ApiError(404)); else vi.mocked(client.cliLogin).mockResolvedValue({ ...cliDetail(), expiresAt: 200 });
  const { root, onDone } = mount(client, "cli"); await settle(); expect(onDone).toHaveBeenCalledTimes(1); expect(root.querySelector("button")).toBeNull(); expect(root.textContent).not.toContain("login-id"); expect(root.textContent).toContain(invalid === "missing" ? "このログイン手続きは利用できません" : "ログイン手続きの期限切れ");
});
it.each([[" abcd efgh ", "ABCD-EFGH"], ["ABCD-EFGO", "ABCD-EFG0"], ["abcdefgl", "ABCD-EFG1"], ["abcdifgl", "ABCD-1FG1"], ["ABCD-EFG", null], ["ABCD-EFGU", null], ["ABCD-EFGHJ", null]])("normalizes confirmation code %s", async (value, expected) => {
  const { root, client } = mount(api(), "cli"); await settle(); root.querySelector("input")!.value = value!; button(root, "CLI ログインを承認").click(); await settle();
  if (expected === null) { expect(client.decideCliLogin).not.toHaveBeenCalled(); expect(root.textContent).toContain("確認コードが不正です（8 文字）"); }
  else expect(client.decideCliLogin).toHaveBeenCalledExactlyOnceWith("login-id", { decision: "approve", confirmationCode: expected });
});
it.each(["request", "cli"] as const)("ignores late reads and detached %s buttons after disposal", async page => {
  const first = mount(api(), page); await settle(); const action = button(first.root, page === "request" ? "拒否" : "CLI ログインを拒否"); first.dispose(); action.click();
  expect(first.client.decide).not.toHaveBeenCalled(); expect(first.client.decideCliLogin).not.toHaveBeenCalled();
  const client = api(); let resolve!: () => void;
  if (page === "request") vi.mocked(client.detail).mockImplementation(() => new Promise(done => { resolve = () => done(fixture()); })); else vi.mocked(client.cliLogin).mockImplementation(() => new Promise(done => { resolve = () => done(cliDetail()); }));
  const late = mount(client, page); late.dispose(); resolve(); await settle(); expect(late.root.textContent).toBe(""); expect(late.onState).not.toHaveBeenCalled(); expect(late.onDone).not.toHaveBeenCalled();
});
it.each(["request", "cli", "pending"] as const)("reports 401 from %s without displaying protected content", async page => {
  const client = api(); vi.mocked(client.detail).mockRejectedValue(new ApiError(401)); vi.mocked(client.cliLogin).mockRejectedValue(new ApiError(401)); vi.mocked(client.list).mockRejectedValue(new ApiError(401));
  const { root, onLoggedOut } = mount(client, page); await settle(); expect(onLoggedOut).toHaveBeenCalledTimes(1); expect(root.querySelector("article")).toBeNull();
});
it.each(["request", "cli"] as const)("ignores late %s decisions after disposal", async page => {
  const client = api(); let resolve!: () => void;
  if (page === "request") vi.mocked(client.decide).mockImplementation(() => new Promise(done => { resolve = () => done("saved"); }));
  else vi.mocked(client.decideCliLogin).mockImplementation(() => new Promise(done => { resolve = () => done("approved"); }));
  const mounted = mount(client, page); await settle(); button(mounted.root, page === "request" ? "拒否" : "CLI ログインを拒否").click(); mounted.dispose(); resolve(); await settle();
  expect(client.detail).toHaveBeenCalledTimes(page === "request" ? 1 : 0); expect(client.cliLogin).toHaveBeenCalledTimes(page === "cli" ? 1 : 0); expect(mounted.onDone).not.toHaveBeenCalled(); expect(mounted.root.textContent).toBe("");
});
it.each(["request", "cli"] as const)("reports 401 on a %s decision without retrying it", async page => {
  const client = api(); vi.mocked(client.decide).mockRejectedValue(new ApiError(401)); vi.mocked(client.decideCliLogin).mockRejectedValue(new ApiError(401));
  const mounted = mount(client, page); await settle(); const action = button(mounted.root, page === "request" ? "拒否" : "CLI ログインを拒否"); action.click(); await settle(); action.click();
  expect(mounted.onLoggedOut).toHaveBeenCalledTimes(1); expect(mounted.root.querySelector("article")).toBeNull(); expect(page === "request" ? client.decide : client.decideCliLogin).toHaveBeenCalledTimes(1);
});
it("retries failed list reads without retaining the old retry button", async () => {
  const client = api(); vi.mocked(client.list).mockRejectedValueOnce(new Error("lost")); const { root } = mount(client, "pending"); await settle(); const retry = button(root, "最新の一覧を取得"); retry.click(); await settle(); retry.click(); expect(client.list).toHaveBeenCalledTimes(2); expect(root.textContent).toContain("Workflow を更新する");
});
it("binds a new decision to the freshly displayed hash after a conflict", async () => {
  const client = api(); vi.mocked(client.decide).mockResolvedValue("stale"); vi.mocked(client.detail).mockResolvedValueOnce(fixture()).mockResolvedValue({ ...fixture(), contentHash: "b".repeat(43) });
  const { root } = mount(client); await settle(); button(root, "拒否").click(); await settle(); button(root, "この申請を承認").click(); await settle(); expect(client.decide).toHaveBeenLastCalledWith("request-1", "approve", "b".repeat(43));
});
it("preserves CLI input through unrelated reactive updates", async () => {
  const root = document.createElement("div"); document.body.append(root); const [count, setCount] = createSignal(0); const client = api();
  disposals.push(render(() => <><span>{count()}</span><CliLoginPage api={client} id="login-id" onLoggedOut={vi.fn()} onDone={vi.fn()} /></>, root)); await settle();
  const input = root.querySelector("input")!; input.value = "ABCD"; setCount(1); expect(root.querySelector("input")).toBe(input); expect(input.value).toBe("ABCD"); expect(client.cliLogin).toHaveBeenCalledTimes(1);
});
