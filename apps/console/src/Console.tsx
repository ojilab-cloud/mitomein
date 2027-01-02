import { createEffect, createSignal, onCleanup, onMount, Show, type JSX } from "solid-js";
import { createHostsApi } from "./hyperv/api.js";
import { HostsPage } from "./hyperv/view.js";
import { createGuestsApi } from "./hyperv/guests-api.js";
import { GuestsPage } from "./hyperv/guests-view.js";
import { createAssertionsApi, type AssertionsApi } from "./assertions/api.js";
import { AssertionApplicationsPage, AssertionPoliciesPage, AssertionReviewPage } from "./assertions/view.js";
import { createSessionsApi } from "./sessions/api.js";
import { SessionsPage } from "./sessions/view.js";
import { Activity, createActivityApi, type ActivityApi } from "./Activity.js";
import { Layout } from "./Layout.js";
import { PolicyPage, type AuthorityApi } from "./authority/index.js";
import { createGithubApi } from "./github/api.js";
import { GithubPage } from "./github/view.js";
import { ApiError, type ConsoleApi } from "./requests/api.js";
import { CliLoginPage, RequestList, RequestPage } from "./requests/pages.js";
import { initialRoute, listen, listOf, paths, remember, replacePath, type Route } from "./routes.js";

export function Console(props: { api: ConsoleApi; authority: AuthorityApi; activity?: ActivityApi; assertions?: AssertionsApi }): JSX.Element {
  const assertions = props.assertions ?? createAssertionsApi();
  const activity = props.activity ?? createActivityApi();
  const github = createGithubApi();
  const sessions = createSessionsApi();
  const hosts = createHostsApi();
  const guests = createGuestsApi();
  const [route, setRoute] = createSignal(initialRoute());
  const [session, setSession] = createSignal<"checking" | "active" | "login" | "leaving" | "failed">("checking");
  const [available, setAvailable] = createSignal(false);
  const [assertionsAvailable, setAssertionsAvailable] = createSignal(false);
  const [list, setList] = createSignal<"pending" | "resolved">("pending");
  const view = () => { const page = route(); return page.kind === "request" ? list() : page.kind; };
  let active = true;
  let finished = false;
  let probe = 0;
  onCleanup(() => { active = false; probe++; });

  function login(): void {
    const page = route();
    const preference = page.kind === "cli-login" && page.requestedHours !== undefined ? `&session-ttl=${page.requestedHours}h` : "";
    remember("id" in page && !finished ? `#${page.kind}=${page.id}${preference}` : paths["id" in page ? listOf(page) : page.kind]);
    setAvailable(false);
    setAssertionsAvailable(false);
    setSession("login");
  }
  async function logout(): Promise<void> {
    remember(null);
    setAvailable(false);
    setAssertionsAvailable(false);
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
  async function discoverAssertions(): Promise<void> {
    try {
      await assertions.probe();
      if (active && session() === "active") setAssertionsAvailable(true);
    } catch (error) {
      if (active && session() === "active" && error instanceof ApiError && error.status === 401) login();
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
      void discoverAssertions();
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
      case "hyperv-guests": return <GuestsPage api={guests} hostsApi={hosts} onLoggedOut={login} />;
      case "sessions": return <SessionsPage api={sessions} onLoggedOut={login} />;
      case "integrations": return <GithubPage api={github} onLoggedOut={login} navigate={url => { remember(paths.integrations); location.assign(url); }} />;
      case "policy": case "permission-sets": return <PolicyPage api={props.authority} githubApi={github} mode={target.kind} onLoggedOut={login} onDenied={denied} />;
      case "assertion-policies": return <AssertionPoliciesPage api={assertions} sessions={sessions} github={github} onLoggedOut={login} />;
      case "assertion-pending": return <AssertionApplicationsPage api={assertions} list="pending" onLoggedOut={login} />;
      case "assertion-history": return <AssertionApplicationsPage api={assertions} list="history" onLoggedOut={login} />;
      case "assertion-request": return <AssertionReviewPage api={assertions} id={target.id} onLoggedOut={login} />;
      default: return <RequestList api={props.api} state={target.kind} onLoggedOut={login} />;
    }
  }
  return <Layout authenticated={session() === "active"} view={view()} policyAvailable={available()} assertionsAvailable={assertionsAvailable()} logout={() => void logout()}>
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
