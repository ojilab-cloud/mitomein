import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { ApiError } from "../requests/api.js";
import { Drawer } from "../components/drawer/index.js";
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
    type Installation = GithubInstallations["installations"][number];
    type Panel = { kind: "identity" | "candidates" | "unlink" } | { kind: "organization" | "unbind"; row: Installation };
    const [panel, setPanel] = createSignal<Panel | null>(null);
    let mounted = true;
    onCleanup(() => { mounted = false; });
    const valid = () => mounted && current(data.value.generation) && !submitted;
    const send = (event: MouseEvent & { currentTarget: HTMLButtonElement }, operation: () => Promise<unknown>, redirect = false) => {
      if (valid() && event.currentTarget.isConnected) void mutate(data.value.generation, operation, redirect);
    };
    const open = (value: Panel, source: HTMLButtonElement) => { if (valid() && source.isConnected) setPanel(value); };
    const identity = data.value.identity.linked;
    return <>
      <article>
        <h1>GitHub</h1>
        <div class="summary-row"><div><p class="status-chip">{identity === null ? "未連携" : "連携済み"}</p>
          <Show when={identity}>{linked => <p class="summary-title">{linked().login}</p>}</Show></div>
          <button type="button" on:click={event => open({ kind: "identity" }, event.currentTarget)}>{identity === null ? "連携" : "編集"}</button>
        </div>
      </article>
      <article>
        <div class="toolbar"><h2>組織</h2><button type="button" on:click={event => open({ kind: "candidates" }, event.currentTarget)}>組織を連携</button></div>
        <ul class="summary-list"><For each={data.value.installations.installations.filter(row => row.binding !== null)}>{row => <li class="summary-row">
          <div><h3 class="summary-title">{row.accountLogin}</h3><p class="summary-meta">連携済み</p>
            <Show when={row.suspended}><p class="status-chip">停止</p></Show><Show when={row.removed}><p class="status-chip">削除済み</p></Show></div>
          <button type="button" on:click={event => open({ kind: "organization", row }, event.currentTarget)}>編集</button>
        </li>}</For></ul>
      </article>
      <Show when={panel()} keyed>{selected => <Drawer title={selected.kind === "identity" ? "GitHub アカウント" : selected.kind === "candidates" ? "組織を連携" : selected.kind === "unlink" ? "GitHub 連携の解除" : selected.kind === "unbind" ? "組織連携の解除" : "組織の連携"} onClose={() => setPanel(null)}>
        <Show when={selected.kind === "identity"}>
          <Show when={identity}>{linked => <dl><dt>アカウント</dt><dd>{linked().login}</dd><dt>GitHub ID</dt><dd>{linked().userId}</dd><dt>連携日時</dt><dd>{new Date(linked().linkedAt * 1000).toLocaleString("ja-JP", { timeZone: "UTC" }) + " UTC"}</dd></dl>}</Show>
          <div class="actions"><button type="button" on:click={event => send(event, () => props.api.link(), true)}>連携</button>
            <Show when={identity}><button type="button" on:click={event => open({ kind: "unlink" }, event.currentTarget)}>解除</button></Show></div>
        </Show>
        <Show when={selected.kind === "candidates"}>
          <ul class="summary-list"><For each={data.value.installations.installations.filter(row => row.binding === null && identity !== null && !row.suspended && !row.removed)}>{row => <li class="summary-row">
            <div><h3 class="summary-title">{row.accountLogin}</h3><details><summary>識別情報</summary><dl><dt>組織 ID</dt><dd>{row.accountId}</dd><dt>Installation ID</dt><dd>{row.installationId}</dd></dl></details></div>
            <button type="button" on:click={event => send(event, () => props.api.bind(row.installationId), true)}>連携</button>
          </li>}</For></ul>
          <Show when={data.value.installations.installUrl !== null}><button type="button" on:click={event => {
            if (!valid() || !event.currentTarget.isConnected) return;
            submitted = true;
            props.navigate(data.value.installations.installUrl!);
          }}>インストール</button></Show>
        </Show>
        <Show when={selected.kind === "unlink"}>
          <p>{identity?.login}</p><p>GitHub アカウントの連携を解除しますか？</p><p>新規発行を停止します。発行済みトークンは残り得ます。</p>
          <button type="button" on:click={event => send(event, () => props.api.unlink())}>解除</button>
        </Show>
        <Show when={selected.kind === "organization" || selected.kind === "unbind" ? selected : null}>{organization => <>
          <h3>{organization().row.accountLogin}</h3><dl><dt>組織 ID</dt><dd>{organization().row.accountId}</dd><dt>Installation ID</dt><dd>{organization().row.installationId}</dd></dl>
          <Show when={selected.kind === "organization"} fallback={<><p>この組織の連携を解除しますか？</p><p>この組織への申請・新規発行を停止します。発行済みトークンは残り得ます。</p><button type="button" on:click={event => send(event, () => props.api.unbind(organization().row.binding!.id))}>解除</button></>}>
            <button type="button" on:click={event => open({ kind: "unbind", row: organization().row }, event.currentTarget)}>解除</button>
          </Show>
        </>}</Show>
      </Drawer>}</Show>
    </>;
  }
  onMount(() => void load());
  return <Show when={state().kind === "ready" && state() as Extract<State, { kind: "ready" }>} keyed fallback={<>
    <p role="status">{state().kind === "loading" ? "取得中…" : state().kind === "updating" ? "更新中…" : state().kind === "error" ? "取得失敗" : "未ログイン"}</p>
    <Show when={state().kind === "error"}><button type="button" on:click={() => { if (active && state().kind === "error") void load(); }}>再取得</button></Show>
  </>}>{value => <Ready value={value} />}</Show>;
}
