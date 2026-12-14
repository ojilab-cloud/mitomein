import { ApiError, type ConsoleApi } from "./api.js";
import { normalizeConfirmationCode, parseLocator, stateLabels, type CliLoginDecision } from "./model.js";
import { append, button, element, renderCliLogin, renderDetail } from "./view.js";

export function mountConsole(root: HTMLElement, api: ConsoleApi): { start(): Promise<void>; invalidate(): void } {
  const document = root.ownerDocument;
  let generation = 0;
  let locator: string | null = null;
  const returnKey = "mitomein.console.return-fragment";
  function storage(action: "take" | "save"): string | null {
    try {
      const store = document.defaultView?.sessionStorage;
      if (action === "save") { if (locator !== null) store?.setItem(returnKey, locator); return null; }
      const saved = store?.getItem(returnKey) ?? null;
      store?.removeItem(returnKey);
      return saved;
    } catch { return null; } // Storage may be disabled; never store content or decisions elsewhere.
  }
  function clear(message: string): number {
    generation++;
    const status = element(document, "p", message);
    status.setAttribute("role", "status");
    root.replaceChildren(status);
    return generation;
  }
  function login(): void {
    storage("save");
    locator = null;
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
    locator = null;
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
    locator = parseLocator(`#request=${id}`) ? `#request=${id}` : null;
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
  async function openCliLogin(id: string, notice?: string, incorrect = false): Promise<void> {
    locator = `#cli-login=${id}`;
    const token = clear("CLI ログインを再取得中…");
    try {
      const detail = await api.cliLogin(id);
      if (token !== generation) return;
      clear(notice ?? "開始元と承認の効果を確認してください。");
      navigation();
      const article = renderCliLogin(document, detail);
      append(root, article);
      if (detail.expiresAt <= Math.floor(Date.now() / 1000)) {
        append(article, element(document, "p", "ログイン手続きの期限を過ぎています。CLI でやり直してください。"));
        return;
      }
      const label = element(document, "label", "CLI に表示された確認コードを入力してください。");
      const code = element(document, "input");
      code.type = "text";
      code.autocomplete = "off";
      code.setAttribute("autocapitalize", "characters");
      code.spellcheck = false;
      append(label, code);
      append(article, label);
      const displayedGeneration = generation;
      let submitted = false;
      const validation = element(document, "p");
      validation.setAttribute("role", "status");
      append(article, validation);
      const send = async (decision: CliLoginDecision): Promise<void> => {
        if (submitted || generation !== displayedGeneration) return;
        if (decision.decision === "approve") {
          const normalized = normalizeConfirmationCode(decision.confirmationCode);
          if (normalized === null) {
            validation.textContent = "CLI に表示された 8 文字の確認コードを入力してください。使用できる文字と長さを確認してください。";
            return;
          }
          decision = { decision: "approve", confirmationCode: normalized };
        }
        submitted = true;
        code.value = "";
        const sending = clear("判断を送信中…");
        try {
          const result = await api.decideCliLogin(id, decision);
          if (sending !== generation) return;
          if (result === "approved" || result === "denied") {
            locator = null;
            clear(result === "approved"
              ? "CLI ログインを承認しました。CLI に戻って結果を確認してください。"
              : "CLI ログインを拒否しました。");
            navigation();
          } else {
            await openCliLogin(id, result === "incorrect"
              ? "確認コードが一致しません。CLI の表示を確認してください。"
              : "別の判断が先に確定しました。状態を再取得しました。", result === "incorrect");
          }
        } catch (error) { if (sending === generation) failure(error); }
      };
      append(article, button(document, "CLI ログインを承認", () => void send({ decision: "approve", confirmationCode: code.value })),
        button(document, "CLI ログインを拒否", () => void send({ decision: "deny" })));
    } catch (error) {
      if (token !== generation) return;
      if (error instanceof ApiError && error.status === 404) {
        locator = null;
        clear("このログイン手続きは利用できません。終了・期限切れなどの状態は区別できません。CLI の結果を確認してください。");
        if (notice !== undefined) append(root, element(document, "p", notice));
        if (incorrect) append(root, element(document, "p", "確認コードの誤入力が 5 回に達した場合も、この手続きは利用できなくなります。CLI でやり直してください。"));
        navigation();
      } else failure(error);
    }
  }
  async function logout(): Promise<void> {
    locator = null;
    storage("take");
    const token = clear("ログアウト中…");
    try { await api.logout(); if (token === generation) login(); }
    catch (error) { if (token === generation) failure(error); }
  }
  async function start(): Promise<void> {
    const fragment = document.defaultView?.location.hash ?? "";
    locator = parseLocator(fragment) ? fragment : null;
    if (locator !== null) {
      try {
        const view = document.defaultView;
        view?.history.replaceState(null, "", view.location.pathname + view.location.search);
      } catch { /* A sandbox may prohibit URL replacement; the fragment is only a locator. */ }
    }
    const token = clear("セッションを確認中…");
    try {
      const authenticated = await api.session();
      if (token !== generation) return;
      if (!authenticated) { login(); return; }
      // Treat the fragment only as a locator, never as displayed or approved content.
      const saved = storage("take");
      locator ??= saved !== null && parseLocator(saved) ? saved : null;
      const target = locator === null ? null : parseLocator(locator);
      locator = null;
      if (target?.kind === "request") await open(target.id);
      else if (target?.kind === "cli-login") await openCliLogin(target.id);
      else await list("pending");
    } catch (error) { if (token === generation) failure(error); }
  }
  return { start, invalidate: () => { clear("画面の内容を破棄しました。最新の申請を取得してください。"); append(root, button(document, "最新の一覧を取得", () => void start())); } };
}
