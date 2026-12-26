import type { ConsoleNavigation, ConsoleView } from "../shell.js";
import { mountAuthority, createGithubAuthorityProvider, type AuthorityApi, type AuthorityScreen } from "../authority/index.js";
import { createGithubApi, type GithubApi } from "../github/api.js";
import { renderGithubIdentity, renderGithubInstallations } from "../github/view.js";
import { ApiError, type ConsoleApi } from "./api.js";
import { normalizeConfirmationCode, parseLocator, stateLabels, type CliLoginDecision } from "./model.js";
import { append, button, element, renderCliLogin, renderDetail } from "./view.js";

export function mountConsole(root: HTMLElement, api: ConsoleApi, options: { githubApi?: GithubApi; authorityApi?: AuthorityApi; navigate?: (url: string) => void; navigation?: ConsoleNavigation } = {}): { start(): Promise<void> } {
  const document = root.ownerDocument;
  const githubApi = options.githubApi ?? createGithubApi();
  const navigate = options.navigate ?? ((url: string) => document.defaultView?.location.assign(url));
  let generation = 0;
  let sessionGeneration = 0;
  let policyAvailable = false;
  let authorityScreen: AuthorityScreen | undefined;
  let fallbackNavigation: HTMLElement | undefined;
  let fallbackGeneration = -1;
  let view: ConsoleView = "pending";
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
    authorityScreen?.stop();
    authorityScreen = undefined;
    generation++;
    const status = element(document, "p", message);
    status.setAttribute("role", "status");
    root.replaceChildren(...(message === "" ? [] : [status]));
    return generation;
  }
  function login(): void {
    sessionGeneration++;
    policyAvailable = false;
    options.navigation?.hide();
    storage("save");
    locator = null;
    clear("未ログイン");
    const link = element(document, "a", "ログイン");
    link.href = "/v1/console/login";
    append(root, link);
  }
  function failure(error: unknown): void {
    if (error instanceof ApiError && error.status === 401) { login(); return; }
    clear("最新の状態を確認できません。");
    append(root, button(document, "最新の一覧を取得", () => void start()));
  }
  function navigation(): void {
    const token = generation;
    const session = sessionGeneration;
    const current = (action: () => void): (() => void) => () => {
      if (session === sessionGeneration && (options.navigation !== undefined || token === generation)) action();
    };
    const handlers = {
      pending: current(() => void list("pending")), resolved: current(() => void list("resolved")),
      integrations: current(() => void github()), logout: current(() => void logout()),
      ...(policyAvailable ? { policy: current(() => void authority("policy")) } : {}),
    };
    if (options.navigation) { options.navigation.show(view, handlers); return; }
    if (fallbackNavigation === undefined || fallbackGeneration !== generation) {
      fallbackNavigation = element(document, "nav"); fallbackNavigation.setAttribute("aria-label", "Console の表示");
      fallbackGeneration = generation; append(root, fallbackNavigation);
    }
    fallbackNavigation.replaceChildren();
    append(fallbackNavigation, button(document, "承認待ち", handlers.pending), button(document, "判断の履歴", handlers.resolved), button(document, "外部連携", handlers.integrations));
    if (handlers.policy !== undefined) append(fallbackNavigation, button(document, "ポリシー", handlers.policy));
    append(fallbackNavigation, button(document, "ログアウト", handlers.logout));
  }
  async function probePolicy(session: number): Promise<void> {
    if (options.authorityApi === undefined) return;
    try {
      await options.authorityApi.read();
      if (session !== sessionGeneration) return;
      policyAvailable = true;
      navigation();
    } catch (error) {
      if (session !== sessionGeneration) return;
      policyAvailable = false;
      if (error instanceof ApiError && error.status === 401) login();
      // Policy availability must not replace the selected feature or its input.
    }
  }
  async function authority(page: "policy"): Promise<void> {
    if (!policyAvailable || options.authorityApi === undefined) return;
    if (authorityScreen !== undefined && view === "policy") {
      view = page; authorityScreen.show(page); navigation(); return;
    }
    view = page; locator = null;
    const token = clear(""); navigation();
    const outlet = element(document, "div"); outlet.className = "authority-screen"; append(root, outlet);
    const screen = mountAuthority(outlet, options.authorityApi, {
      providers: [createGithubAuthorityProvider(githubApi)],
      onLoggedOut: login,
      onAccessChange(allowed) {
        if (token !== generation) return;
        policyAvailable = allowed; navigation();
      },
    });
    authorityScreen = screen; screen.show(page);
    const allowed = await screen.start();
    if (token === generation && !allowed && !policyAvailable) await list("pending");
  }
  async function list(state: "pending" | "resolved", cursor?: string): Promise<void> {
    view = state;
    locator = null;
    const token = clear("一覧を取得中…");
    try {
      const page = await (cursor === undefined ? api.list(state) : api.list(state, cursor));
      const requests = page.requests;
      if (token !== generation) return;
      clear("");
      navigation();
      append(root, element(document, "h1", state === "pending" ? "承認待ちの申請" : "判断の履歴"));
      const entries = element(document, "ul");
      for (const request of requests) {
        const item = element(document, "li");
        append(item, button(document, `${request.content.intent} · ${stateLabels[request.state]}`, () => void open(request.content.requestId)));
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
    view = "pending";
    locator = parseLocator(`#request=${id}`) ? `#request=${id}` : null;
    const token = clear("申請を再取得中…");
    try {
      const detail = await api.detail(id);
      if (token !== generation) return;
      clear(notice ?? "");
      view = detail.state === "pending" ? "pending" : "resolved";
      navigation();
      const article = renderDetail(document, detail);
      append(root, article);
      if (detail.state !== "pending") return;
      // A local clock is not an authorization source; Broker still checks all bases.
      if (detail.content.approvalExpiresAt <= Math.floor(Date.now() / 1000)) {
        append(article, element(document, "p", "承認期限切れ"));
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
            ? "申請の状態が変わりました。判断は未確定です。"
            : "状態を更新しました。");
        } catch (error) { if (sending === generation) failure(error); }
      };
      append(article, button(document, "この内容を承認", () => void send("approve")), button(document, "拒否", () => void send("reject")));
    } catch (error) { if (token === generation) failure(error); }
  }
  async function openCliLogin(id: string, notice?: string): Promise<void> {
    view = "cli-login";
    locator = `#cli-login=${id}`;
    const token = clear("CLI ログインを再取得中…");
    try {
      const detail = await api.cliLogin(id);
      if (token !== generation) return;
      clear(notice ?? "");
      navigation();
      const article = renderCliLogin(document, detail);
      append(root, article);
      if (detail.expiresAt <= Math.floor(Date.now() / 1000)) {
        append(article, element(document, "p", "ログイン手続きの期限切れ"));
        return;
      }
      const label = element(document, "label", "CLI 確認コード");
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
            validation.textContent = "確認コードが不正です（8 文字）。";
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
              ? "CLI ログインを承認しました。"
              : "CLI ログインを拒否しました。");
            navigation();
          } else {
            await openCliLogin(id, result === "incorrect"
              ? "確認コードが一致しません。"
              : "別の判断が先に確定しました。");
          }
        } catch (error) { if (sending === generation) cliLoginFailure(error, id); }
      };
      append(article, button(document, "CLI ログインを承認", () => void send({ decision: "approve", confirmationCode: code.value })),
        button(document, "CLI ログインを拒否", () => void send({ decision: "deny" })));
    } catch (error) {
      if (token !== generation) return;
      if (error instanceof ApiError && error.status === 404) {
        locator = null;
        clear("このログイン手続きは利用できません。");
        if (notice !== undefined) append(root, element(document, "p", notice));
        navigation();
      } else cliLoginFailure(error, id);
    }
  }
  function cliLoginFailure(error: unknown, id: string): void {
    if (!(error instanceof ApiError) || error.status !== 403) { failure(error); return; }
    const token = clear("CLI ログインを確認できません。このインスタンスに登録した本人でログインしているか確認してください。");
    navigation();
    append(root, button(document, "CLI ログインを再取得", () => { if (token === generation) void openCliLogin(id); }));
  }
  function githubFailure(error: unknown): void {
    if (error instanceof ApiError && error.status === 401) { login(); return; }
    clear("取得失敗");
    navigation();
    append(root, button(document, "再取得", () => void github()));
  }
  async function github(): Promise<void> {
    view = "integrations";
    locator = null;
    const token = clear("取得中…");
    try {
      const identity = await githubApi.identity();
      if (token !== generation) return;
      const installations = await githubApi.installations();
      if (token !== generation) return;
      clear("");
      navigation();
      const article = renderGithubIdentity(document, identity);
      append(root, article);
      const displayedGeneration = generation;
      let submitted = false;
      const send = async (operation: () => Promise<string>): Promise<void> => {
        if (submitted || displayedGeneration !== generation) return;
        submitted = true;
        const sending = clear("更新中…");
        try {
          const url = await operation();
          if (sending !== generation) return;
          navigate(url);
        } catch (error) { if (sending === generation) githubFailure(error); }
      };
      append(article, button(document, "連携", () => void send(() => githubApi.link())));
      if (identity.linked !== null) append(article, button(document, "解除", () => {
        if (submitted || displayedGeneration !== generation) return;
        submitted = true;
        const sending = clear("更新中…");
        void githubApi.unlink().then(async () => {
          if (sending === generation) await github();
        }).catch((error: unknown) => { if (sending === generation) githubFailure(error); });
      }));
      append(root, renderGithubInstallations(document, installations, identity.linked !== null, {
        install(url) { if (!submitted && displayedGeneration === generation) { submitted = true; navigate(url); } },
        bind(id) { void send(() => githubApi.bind(id)); },
        unbind(id) {
          if (submitted || displayedGeneration !== generation) return;
          submitted = true;
          const sending = clear("更新中…");
          void githubApi.unbind(id).then(async () => {
            if (sending === generation) await github();
          }).catch((error: unknown) => { if (sending === generation) githubFailure(error); });
        },
      }));
    } catch (error) { if (token === generation) githubFailure(error); }
  }
  async function logout(): Promise<void> {
    sessionGeneration++;
    policyAvailable = false;
    options.navigation?.hide();
    locator = null;
    storage("take");
    const token = clear("ログアウト中…");
    try { await api.logout(); if (token === generation) login(); }
    catch (error) { if (token === generation) failure(error); }
  }
  async function start(): Promise<void> {
    const session = ++sessionGeneration;
    policyAvailable = false;
    options.navigation?.hide();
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
      void probePolicy(session);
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
  return { start };
}
