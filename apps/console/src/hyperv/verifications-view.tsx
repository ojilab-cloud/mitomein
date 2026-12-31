import { createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import { ApiError } from "../requests/api.js";
import { refused, type CredentialJSON } from "../webauthn/api.js";
import { getCredential, supported } from "../webauthn/authenticator.js";
import type { Verification, VerificationChallenge, VerificationsApi } from "./verifications-api.js";
import { verificationStrings as t } from "./verifications-strings.js";

type State = { readonly kind: "loading" | "failed" }
  /** `clock` is this page's monotonic time before the Broker read `now`, so a deadline is never shown late. */
  | { readonly kind: "list"; readonly rows: readonly Verification[]; readonly now: number; readonly clock: number }
  | { readonly kind: "confirm"; readonly row: Verification; readonly challenge: VerificationChallenge };

const dateFormat = new Intl.DateTimeFormat(document.documentElement.lang || "ja", { dateStyle: "medium", timeStyle: "long" });
const date = (seconds: number) => dateFormat.format(new Date(seconds * 1000));

export function VerificationsDrawer(props: { api: VerificationsApi; onClose(): void; onLoggedOut(): void }): JSX.Element {
  const [state, setState] = createSignal<State>({ kind: "loading" });
  const [message, setMessage] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [elapsed, setElapsed] = createSignal(false);
  const lifetime = new AbortController();
  const active = () => !lifetime.signal.aborted;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let region!: HTMLDivElement;
  onCleanup(() => { lifetime.abort(); clearTimeout(timer); });
  const title = () => state().kind === "confirm" ? t.confirmTitle : t.title;
  const loggedOut = (error: unknown) => { if (error instanceof ApiError && error.status === 401) { props.onLoggedOut(); return true; } return false; };

  async function load(): Promise<void> {
    clearTimeout(timer);
    setState({ kind: "loading" });
    const clock = performance.now();
    try {
      const { now, verifications } = await props.api.read();
      if (active()) setState({ kind: "list", rows: verifications, now, clock });
    } catch (error) { if (active() && !loggedOut(error)) setState({ kind: "failed" }); }
  }
  /** One operation at a time. A failed operation is never sent again from here. */
  async function run(operation: () => Promise<void>): Promise<void> {
    if (!active() || busy()) return;
    setBusy(true); setMessage("");
    try { await operation(); }
    finally { if (active()) { setBusy(false); region.focus(); } }
  }
  const refresh = () => void run(load);
  const select = (row: Verification, list: Extract<State, { kind: "list" }>) => run(async () => {
    let challenge: VerificationChallenge;
    try { challenge = await props.api.challenge(row.id); }
    catch (error) {
      if (!active() || loggedOut(error)) return;
      setMessage(refused(error) ? t.selectRefused : t.selectFailed);
      await load();
      return;
    }
    if (!active()) return;
    const remaining = (challenge.expiresAt - list.now) * 1000 - (performance.now() - list.clock);
    setElapsed(remaining <= 0);
    clearTimeout(timer);
    timer = setTimeout(() => setElapsed(true), Math.max(0, remaining));
    setState({ kind: "confirm", row, challenge });
  });
  const confirm = (row: Verification, challenge: VerificationChallenge) => run(async () => {
    if (elapsed()) return;
    let credential: CredentialJSON;
    try { credential = await getCredential(challenge.options, lifetime.signal); }
    catch { if (active()) setMessage(t.getStopped); return; }
    if (!active() || elapsed()) return;
    try {
      const validUntil = await props.api.confirm(row.id, credential);
      if (!active()) return;
      setMessage(t.accepted(date(validUntil)));
    } catch (error) {
      if (!active() || loggedOut(error)) return;
      setMessage(refused(error) ? t.refused : t.uncertain);
    }
    // Reading is safe even when the response was lost.
    await load();
  });
  onMount(() => void load());

  const Target = (own: { row: Verification }) => <dl>
    <dt>{t.purposeLabel}</dt><dd>{t.purpose}</dd>
    <dt>{t.workload}</dt><dd><code>{own.row.workload}</code></dd><dt>{t.vm}</dt><dd><code>{own.row.vm}</code></dd>
    <dt>{t.uid}</dt><dd><code>{own.row.osUser}</code></dd><dt>{t.guest}</dt><dd><code>{own.row.guest}</code></dd>
    <dt>{t.host}</dt><dd><code>{own.row.host}</code></dd><dt>{t.organizationId}</dt><dd>{own.row.organizationId}</dd>
    <dt>{t.repositoryId}</dt><dd>{own.row.repositoryId}</dd><dt>{t.created}</dt><dd>{date(own.row.createdAt)}</dd>
    <dt>{t.expires}</dt><dd>{date(own.row.expiresAt)}</dd>
  </dl>;
  function content(value: State): JSX.Element {
    switch (value.kind) {
      case "loading": return <p role="status">{t.loading}</p>;
      case "failed": return <><p role="alert">{t.failed}</p><button type="button" disabled={busy()} on:click={refresh}>{t.retry}</button></>;
      case "list": return <>
        <p>{t.intro}</p>
        <Show when={value.rows.length} fallback={<p>{t.empty}</p>}><ul><For each={value.rows}>{row => <li>
          <Target row={row} /><button type="button" disabled={busy()} on:click={() => void select(row, value)}>{t.select}</button>
        </li>}</For></ul></Show>
        <button type="button" disabled={busy()} on:click={refresh}>{t.retry}</button>
      </>;
      case "confirm": return <>
        <Target row={value.row} />
        <dl><dt>{t.fingerprint}</dt><dd><code>{value.challenge.fingerprint}</code></dd></dl>
        <ul><For each={t.notes}>{note => <li>{note}</li>}</For></ul>
        <Show when={!supported()}><p role="alert">{t.unsupported}</p></Show>
        <Show when={elapsed()}><p role="alert">{t.expired}</p></Show>
        <button type="button" disabled={busy() || elapsed() || !supported()} on:click={() => void confirm(value.row, value.challenge)}>{t.confirm}</button>
        <button type="button" disabled={busy()} on:click={refresh}>{t.back}</button>
      </>;
    }
  }
  return <Drawer title={title()} busy={busy()} onClose={() => { if (!busy()) props.onClose(); }}>
    <div role="status"><Show when={message()}><p>{message()}</p></Show><Show when={busy() && state().kind === "confirm"}><p>{t.working}</p></Show></div>
    <div ref={region} role="group" tabindex="-1" aria-label={title()}><Show when={state()} keyed>{content}</Show></div>
  </Drawer>;
}
