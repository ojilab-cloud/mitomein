import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import { ApiError } from "../requests/api.js";
import { type CliSession, type SessionsApi } from "./api.js";
import { strings as t } from "./strings.js";

export function SessionsPage(props: { api: SessionsApi; onLoggedOut(): void }) {
  const [sessions, setSessions] = createSignal<readonly CliSession[]>([]);
  const [state, setState] = createSignal<"loading" | "ready" | "failed">("loading");
  const [selected, setSelected] = createSignal<CliSession | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [message, setMessage] = createSignal("");
  let active = true;
  onCleanup(() => { active = false; });
  const expired = (error: unknown) => { if (error instanceof ApiError && error.status === 401) { props.onLoggedOut(); return true; } return false; };
  async function read() {
    if (!active) return;
    setState("loading");
    try { const rows = await props.api.read(); if (active) { setSessions(rows); setState("ready"); } }
    catch (error) { if (active && !expired(error)) setState("failed"); }
  }
  async function revoke(session: CliSession) {
    if (!active || busy()) return;
    setBusy(true); setMessage("");
    try {
      await props.api.revoke(session.id);
      if (active) { setSelected(null); setMessage(t.done); await read(); }
    } catch (error) {
      if (active && !expired(error)) { setSelected(null); setMessage(t.uncertain); setState("failed"); }
    } finally { if (active) setBusy(false); }
  }
  onMount(() => void read());
  const date = (seconds: number) => new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "long" }).format(new Date(seconds * 1000));
  return <section><h1>{t.title}</h1>
    <Show when={message()}><p role="status">{message()}</p></Show>
    <Show when={state() === "loading"}><p role="status">{t.loading}</p></Show>
    <Show when={state() === "failed"}><p role="alert">{t.failed}</p><button on:click={() => void read()}>{t.retry}</button></Show>
    <Show when={state() === "ready"}>
      <Show when={sessions().length} fallback={<p>{t.empty}</p>}>
        <ul><For each={sessions()}>{session => <li><strong>{session.label || t.unnamed}</strong> · {t.expires}: {date(session.expiresAt)}
          <details><summary>{t.details}</summary><dl><dt>{t.id}</dt><dd><code>{session.id}</code></dd></dl>
            <button on:click={() => setSelected(session)}>{t.revoke}</button></details>
        </li>}</For></ul>
      </Show>
    </Show>
    <Show when={selected()} keyed>{session => <Drawer title={t.revoke} busy={busy()} onClose={() => { if (!busy()) setSelected(null); }}>
      <p>{session.label || t.unnamed}</p><dl><dt>{t.id}</dt><dd><code>{session.id}</code></dd><dt>{t.expires}</dt><dd>{date(session.expiresAt)}</dd></dl>
      <p>{t.impact}</p><p>{t.tokens}</p>
      <button disabled={busy()} on:click={() => void revoke(session)}>{t.confirm}</button>
      <button disabled={busy()} on:click={() => setSelected(null)}>{t.cancel}</button>
    </Drawer>}</Show>
  </section>;
}
