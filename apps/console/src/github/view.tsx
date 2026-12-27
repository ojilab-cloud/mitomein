import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { ApiError } from "../requests/api.js";
import type { GithubApi } from "./api.js";
import type { GithubIdentity, GithubInstallations } from "./model.js";

type State = { kind: "loading" | "updating" | "error" | "logged-out" }
  | { kind: "ready"; identity: GithubIdentity; installations: GithubInstallations; generation: number };

export function GithubPage(props: { api: GithubApi; onLoggedOut: () => void; navigate: (url: string) => void }) {
  const [state, setState] = createSignal<State>({ kind: "loading" });
  let active = true;
  let generation = 0;
  let submitted = false;
  onCleanup(() => { active = false; generation++; });
  const current = (token: number) => active && generation === token;
  function failure(error: unknown, token: number): void {
    if (!current(token)) return;
    generation++;
    if (error instanceof ApiError && error.status === 401) {
      setState({ kind: "logged-out" });
      props.onLoggedOut();
    } else setState({ kind: "error" });
  }
  async function load(): Promise<void> {
    if (!active) return;
    const token = ++generation;
    setState({ kind: "loading" });
    try {
      const identity = await props.api.identity();
      if (!current(token)) return;
      const installations = await props.api.installations();
      if (!current(token)) return;
      submitted = false;
      setState({ kind: "ready", identity, installations, generation: token });
    } catch (error) { failure(error, token); }
  }
  async function mutate(token: number, operation: () => Promise<unknown>, redirect: boolean): Promise<void> {
    if (!current(token) || submitted) return;
    submitted = true;
    const sending = ++generation;
    setState({ kind: "updating" });
    try {
      const result = await operation();
      if (!current(sending)) return;
      if (redirect) props.navigate(result as string);
      else await load();
    } catch (error) { failure(error, sending); }
  }
  function Ready(data: { value: Extract<State, { kind: "ready" }> }) {
    const [expanded, setExpanded] = createSignal(false);
    let mounted = true;
    onCleanup(() => { mounted = false; });
    const valid = () => mounted && current(data.value.generation) && !submitted;
    const send = (event: MouseEvent & { currentTarget: HTMLButtonElement }, operation: () => Promise<unknown>, redirect = false) => {
      if (valid() && event.currentTarget.isConnected) void mutate(data.value.generation, operation, redirect);
    };
    return <>
      <article>
        <h1>GitHub</h1><p>{data.value.identity.linked === null ? "未連携" : "連携済み"}</p>
        <Show when={data.value.identity.linked}>{identity => <>
          <dl><dt>アカウント</dt><dd>{identity().login}</dd><dt>連携日時</dt><dd>{new Date(identity().linkedAt * 1000).toLocaleString("ja-JP", { timeZone: "UTC" }) + " UTC"}</dd></dl>
          <details><summary>識別情報</summary><p>GitHub ID: {identity().userId}</p></details>
        </>}</Show>
        <button type="button" on:click={event => send(event, () => props.api.link(), true)}>連携</button>
        <Show when={data.value.identity.linked !== null}><button type="button" on:click={event => send(event, () => props.api.unlink())}>解除</button></Show>
      </article>
      <article>
        <h2>組織</h2>
        <ul><For each={data.value.installations.installations.filter(row => row.binding !== null || (expanded() && data.value.identity.linked !== null && !row.suspended && !row.removed))}>{row => <li>
          <h3>{row.accountLogin}</h3>
          <details><summary>識別情報</summary><dl><dt>組織 ID</dt><dd>{row.accountId}</dd><dt>Installation ID</dt><dd>{row.installationId}</dd></dl></details>
          <Show when={row.suspended}><p>停止</p></Show><Show when={row.removed}><p>削除済み</p></Show>
          <Show when={row.binding} fallback={<button type="button" on:click={event => send(event, () => props.api.bind(row.installationId), true)}>連携</button>}>{bound => <>
            <p>連携済み</p><button type="button" on:click={event => send(event, () => props.api.unbind(bound().id))}>解除</button>
          </>}</Show>
        </li>}</For></ul>
        <div><Show when={expanded() && data.value.installations.installUrl !== null}><button type="button" on:click={event => {
          if (!valid() || !event.currentTarget.isConnected) return;
          submitted = true;
          props.navigate(data.value.installations.installUrl!);
        }}>インストール</button></Show></div>
        <button type="button" aria-expanded={expanded()} on:click={() => { if (valid()) setExpanded(value => !value); }}>{expanded() ? "閉じる" : "組織を連携"}</button>
      </article>
    </>;
  }
  onMount(() => void load());
  return <Show when={state().kind === "ready" && state() as Extract<State, { kind: "ready" }>} keyed fallback={<>
    <p role="status">{state().kind === "loading" ? "取得中…" : state().kind === "updating" ? "更新中…" : state().kind === "error" ? "取得失敗" : "未ログイン"}</p>
    <Show when={state().kind === "error"}><button type="button" on:click={() => { if (active && state().kind === "error") void load(); }}>再取得</button></Show>
  </>}>{value => <Ready value={value} />}</Show>;
}
