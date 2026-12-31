import { createEffect, createSignal, onCleanup, onMount, Show, type JSX } from "solid-js";
import { createHostsApi } from "./hyperv/api.js";
import { HostsPage } from "./hyperv/view.js";
import { createGuestsApi } from "./hyperv/guests-api.js";
import { GuestsPage } from "./hyperv/guests-view.js";
import { createPermitsApi } from "./hyperv/permits-api.js";
import { createVerificationsApi } from "./hyperv/verifications-api.js";
import { createSessionsApi } from "./sessions/api.js";
import { SessionsPage } from "./sessions/view.js";
import { createWebauthnApi } from "./webauthn/api.js";
import { WebauthnPage } from "./webauthn/view.js";
import { Activity, createActivityApi, type ActivityApi } from "./Activity.js";
import { Layout } from "./Layout.js";
import { PolicyPage, type AuthorityApi } from "./authority/index.js";
import { createGithubApi } from "./github/api.js";
import { GithubPage } from "./github/view.js";
import { ApiError, type ConsoleApi } from "./requests/api.js";
import { CliLoginPage, RequestList, RequestPage } from "./requests/pages.js";
import { initialRoute, listen, paths, remember, replacePath, type Route } from "./routes.js";

export function Console(props: { api: ConsoleApi; authority: AuthorityApi; activity?: ActivityApi }): JSX.Element {
  const activity = props.activity ?? createActivityApi();
  const github = createGithubApi();
  const sessions = createSessionsApi();
  const hosts = createHostsApi();
  const guests = createGuestsApi();
  const permits = createPermitsApi();
  const verifications = createVerificationsApi();
  const webauthn = createWebauthnApi();
  const [route, setRoute] = createSignal(initialRoute());
  const [session, setSession] = createSignal<"checking" | "active" | "login" | "leaving" | "failed">("checking");
  const [available, setAvailable] = createSignal(false);
  const [list, setList] = createSignal<"pending" | "resolved">("pending");
  const view = () => { const page = route(); return page.kind === "request" ? list() : page.kind; };
  let active = true;
  let finished = false;
  let probe = 0;
  onCleanup(() => { active = false; probe++; });

  function login(): void {
    const page = route();
    const preference = page.kind === "cli-login" && page.requestedHours !== undefined ? `&session-ttl=${page.requestedHours}h` : "";
    remember("id" in page && !finished ? `#${page.kind}=${page.id}${preference}` : paths["id" in page ? "pending" : page.kind]);
    setAvailable(false);
    setSession("login");
  }
  async function logout(): Promise<void> {
    remember(null);
    setAvailable(false);
    setSession("leaving");
    try { await props.api.logout(); if (active) setSession("login"); }
    catch { if (active) setSession("failed"); }
  }
  function show(page: Route): void {
    finished = false;
    if (page.kind === "policy" || page.kind === "permission-sets") { probe++; setAvailable(true); }
    setRoute(page);
  }
  function denied(): void {
    setAvailable(false);
    replacePath(paths.pending);
    show({ kind: "pending" });
  }
  async function discover(): Promise<void> {
    const token = ++probe;
    try {
      await activity.probe();
      if (token === probe && session() === "active") setAvailable(true);
    } catch (error) {
      if (token === probe && session() === "active" && error instanceof ApiError && error.status === 401) login();
    }
  }
  async function start(): Promise<void> {
    setSession("checking");
    try {
      const authenticated = await props.api.session();
      if (!active) return;
      if (!authenticated) { login(); return; }
      setSession("active");
      if (route().kind === "policy" || route().kind === "permission-sets") setAvailable(true);
      else void discover();
    } catch { if (active) setSession("failed"); }
  }
  onMount(() => { void start(); });
  createEffect(() => {
    if (session() === "active") onCleanup(listen(show));
  });
  function page(target: Route): JSX.Element {
    switch (target.kind) {
      case "home": case "tokens": return <Activity api={activity} page={target.kind} onLoggedOut={login} />;
      case "request": return <RequestPage api={props.api} id={target.id} onLoggedOut={login} onState={setList} />;
      case "cli-login": return <CliLoginPage api={props.api} id={target.id} requestedHours={target.requestedHours} onLoggedOut={login} onDone={() => { finished = true; }} />;
      case "hyperv-hosts": return <HostsPage api={hosts} onLoggedOut={login} />;
      case "hyperv-guests": return <GuestsPage api={guests} hostsApi={hosts} permitsApi={permits} verificationsApi={verifications} githubApi={github} onLoggedOut={login} />;
      case "webauthn": return <WebauthnPage api={webauthn} onLoggedOut={login} navigate={url => location.assign(url)} />;
      case "sessions": return <SessionsPage api={sessions} onLoggedOut={login} />;
      case "integrations": return <GithubPage api={github} onLoggedOut={login} navigate={url => { remember(paths.integrations); location.assign(url); }} />;
      case "policy": case "permission-sets": return <PolicyPage api={props.authority} githubApi={github} mode={target.kind} onLoggedOut={login} onDenied={denied} />;
      default: return <RequestList api={props.api} state={target.kind} onLoggedOut={login} />;
    }
  }
  return <Layout authenticated={session() === "active"} view={view()} policyAvailable={available()} logout={() => void logout()}>
    <Show when={session() === "active"} fallback={
      <div role="status">
        <Show when={session() === "checking"}>セッションを確認中…</Show>
        <Show when={session() === "leaving"}>ログアウト中…</Show>
        <Show when={session() === "failed"}>最新の状態を確認できません。<button type="button" on:click={() => void start()}>再取得</button></Show>
        <Show when={session() === "login"}>
          <span class="visually-hidden">未ログイン</span>
          <a class="login-action" href="/v1/console/login">ログイン</a>
        </Show>
      </div>
    }><Show when={route()} keyed>{page}</Show></Show>
  </Layout>;
}
