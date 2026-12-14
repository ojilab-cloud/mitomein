import { ApiError, type ConsoleApi } from "./api.js";
import { stateLabels } from "./model.js";
import { append, button, element, renderDetail } from "./view.js";

export function mountConsole(root: HTMLElement, api: ConsoleApi): { start(): Promise<void>; invalidate(): void } {
  const document = root.ownerDocument;
  let generation = 0;
  function clear(message: string): number {
    generation++;
    const status = element(document, "p", message);
    status.setAttribute("role", "status");
    root.replaceChildren(status);
    return generation;
  }
  function login(): void {
    clear("Console にログインしてください。ログインだけでは申請は承認されません。");
    const link = element(document, "a", "ログイン");
    link.href = "/v1/console/login";
    append(root, link);
  }
  function failure(error: unknown): void {
    if (error instanceof ApiError && error.status === 401) { login(); return; }
    clear("最新の状態を確認できません。判断は自動再送しません。結果が不明な場合も再取得して確認してください。");
    append(root, button(document, "最新の一覧を取得", () => void start()));
  }
  function navigation(): void {
    const nav = element(document, "nav");
    nav.setAttribute("aria-label", "申請の表示");
    append(nav, button(document, "承認待ち", () => void list("pending")), button(document, "判断の履歴", () => void list("resolved")), button(document, "ログアウト", () => void logout()));
    append(root, nav);
  }
  async function list(state: "pending" | "resolved", cursor?: string): Promise<void> {
    const token = clear("一覧を取得中…");
    try {
      const page = await (cursor === undefined ? api.list(state) : api.list(state, cursor));
      const requests = page.requests;
      if (token !== generation) return;
      clear(state === "pending" ? "承認待ちの申請" : "判断の履歴");
      navigation();
      const entries = element(document, "ul");
      for (const request of requests) {
        const item = element(document, "li");
        append(item, button(document, `${request.content.requestId} · ${stateLabels[request.state]}`, () => void open(request.content.requestId)));
        append(entries, item);
      }
      append(root, entries);
      if (page.nextCursor !== null) {
        const next = page.nextCursor;
        const displayedGeneration = generation;
        append(root, button(document, "次のページ", () => {
          if (generation === displayedGeneration) void list(state, next);
        }));
      }
      if (requests.length === 0) append(root, element(document, "p", "該当する申請はありません。"));
    } catch (error) { if (token === generation) failure(error); }
  }
  async function open(id: string, notice?: string): Promise<void> {
    const token = clear("申請を再取得中…");
    try {
      const detail = await api.detail(id);
      if (token !== generation) return;
      clear(notice ?? "最新の申請を取得しました。");
      navigation();
      const article = renderDetail(document, detail);
      append(root, article);
      if (detail.state !== "pending") return;
      // A local clock is not an authorization source; Broker still checks all bases.
      if (detail.content.approvalExpiresAt <= Math.floor(Date.now() / 1000)) {
        append(article, element(document, "p", "表示された承認期限を過ぎています。最新の一覧を取得してください。"));
        return;
      }
      const displayedGeneration = generation;
      let submitted = false;
      const send = async (action: "approve" | "reject"): Promise<void> => {
        if (submitted || generation !== displayedGeneration) return;
        submitted = true;
        const sending = clear("判断を送信中…");
        try {
          const result = await api.decide(id, action, detail.contentHash);
          if (sending !== generation) return;
          await open(id, result === "stale"
            ? "申請の状態が変わったため判断は確定しませんでした。再取得した内容を確認してください。"
            : "送信後の状態を再取得しました。下の結果を確認してください。");
        } catch (error) { if (sending === generation) failure(error); }
      };
      append(article, element(document, "p", "この申請全体について判断します。権限の一部だけを承認することはできません。"),
        button(document, "この内容を承認", () => void send("approve")), button(document, "拒否", () => void send("reject")));
    } catch (error) { if (token === generation) failure(error); }
  }
  async function logout(): Promise<void> {
    const token = clear("ログアウト中…");
    try { await api.logout(); if (token === generation) login(); }
    catch (error) { if (token === generation) failure(error); }
  }
  async function start(): Promise<void> {
    const token = clear("セッションを確認中…");
    try {
      const authenticated = await api.session();
      if (token !== generation) return;
      if (!authenticated) { login(); return; }
      // Treat the fragment only as a locator, never as displayed or approved content.
      const fragment = document.defaultView?.location.hash ?? "";
      const match = /^#request=([A-Za-z0-9_-]{43})$/.exec(fragment);
      if (match?.[1] && match[0] === fragment) await open(match[1]);
      else await list("pending");
    } catch (error) { if (token === generation) failure(error); }
  }
  return { start, invalidate: () => { clear("画面の内容を破棄しました。最新の申請を取得してください。"); append(root, button(document, "最新の一覧を取得", () => void start())); } };
}
