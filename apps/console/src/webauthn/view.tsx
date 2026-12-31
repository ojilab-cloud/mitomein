import { createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import { ApiError } from "../requests/api.js";
import { paths, replacePath } from "../routes.js";
import { refused, type Authorization, type CredentialJSON, type Pending, type Registration, type WebauthnApi } from "./api.js";
import { createCredential, getCredential, supported } from "./authenticator.js";
import { strings as t } from "./strings.js";

/** Set by the Broker's callback. Anyone can put it in a link, so it only selects a notice. */
const failedMark = "?authorization=failed";
type Text = typeof t[keyof typeof t];
type Step = { readonly kind: "registered" | "start" }
  | { readonly kind: "authorize"; readonly value: Authorization }
  | { readonly kind: "confirm"; readonly value: Pending };
type State = { readonly kind: "loading" }
  /** Only the Human's request reads the state again. */
  | { readonly kind: "stale"; readonly reason: Text }
  | { readonly kind: "ready"; readonly registrations: readonly Registration[]; readonly step: Step };

export function WebauthnPage(props: { api: WebauthnApi; onLoggedOut(): void; navigate(url: string): void }): JSX.Element {
  const [state, setState] = createSignal<State>({ kind: "loading" });
  const [message, setMessage] = createSignal<Text | "">("");
  const [busy, setBusy] = createSignal(false);
  const [elapsed, setElapsed] = createSignal(false);
  const [removing, setRemoving] = createSignal<Registration | null>(null);
  const [consent, setConsent] = createSignal(false);
  const lifetime = new AbortController();
  const active = () => !lifetime.signal.aborted;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let status!: HTMLDivElement;
  onCleanup(() => { lifetime.abort(); clearTimeout(timer); });

  const ready = () => { const value = state(); return value.kind === "ready" ? value : null; };
  const reason = () => { const value = state(); return value.kind === "stale" ? value.reason : null; };
  function show(registrations: readonly Registration[], step: Step): void {
    clearTimeout(timer);
    setElapsed(false);
    if ("value" in step) timer = setTimeout(() => setElapsed(true), Math.max(0, step.value.expiresAt * 1000 - Date.now()));
    setState({ kind: "ready", registrations, step });
    if (location.search !== failedMark) return;
    // The Broker's answer takes precedence: a current or pending key contradicts the notice.
    if (step.kind === "start") setMessage(t.authorizationFailed);
    replacePath(paths.webauthn);
  }
  function failed(error: unknown, unknownResult: Text, refusal: Text = t.refused): void {
    if (error instanceof ApiError && error.status === 401) props.onLoggedOut();
    else setState({ kind: "stale", reason: refused(error) ? refusal : unknownResult });
  }
  async function load(): Promise<void> {
    setState({ kind: "loading" });
    try {
      const registrations = await props.api.read();
      if (!active()) return;
      if (registrations.some(row => row.revokedAt === null)) { show(registrations, { kind: "registered" }); return; }
      const value = await props.api.pending();
      if (active()) show(registrations, value ? { kind: "confirm", value } : { kind: "start" });
    } catch (error) { if (active()) failed(error, t.unavailable); }
  }
  /** One operation at a time. A failed operation is never sent again from here. */
  async function run(operation: () => Promise<void>): Promise<void> {
    if (!active() || busy()) return;
    setBusy(true); setMessage("");
    try { await operation(); }
    catch (error) { if (active()) failed(error, t.uncertain); }
    finally {
      if (active()) {
        setBusy(false); setRemoving(null);
        // The pressed button may be gone; keep keyboard users near the result.
        if (document.activeElement === document.body) status.focus();
      }
    }
  }
  const register = (registrations: readonly Registration[]) => run(async () => {
    const attempt = await props.api.attempt();
    if (!active()) return;
    let credential: CredentialJSON;
    try { credential = await createCredential(attempt.options, lifetime.signal); }
    catch { if (active()) setMessage(t.createStopped); return; }
    if (!active()) return;
    let value: Authorization;
    try { value = await props.api.authorize(attempt.id, credential); }
    catch (error) { if (active()) failed(error, t.authorizeUncertain, t.authorizeRefused); return; }
    if (active()) show(registrations, { kind: "authorize", value });
  });
  const confirm = (value: Pending) => run(async () => {
    let credential: CredentialJSON;
    try { credential = await getCredential(value.options, lifetime.signal); }
    catch { if (active()) setState({ kind: "stale", reason: t.getStopped }); return; }
    if (!active()) return;
    await props.api.confirm(value.id, credential);
    if (!active()) return;
    setMessage(t.registered);
    await load();
  });
  const remove = (id: string) => run(async () => {
    await props.api.remove(id);
    if (!active()) return;
    setRemoving(null); setMessage(t.removed);
    await load();
  });
  function leave(value: Authorization): void {
    if (!active() || busy() || elapsed()) return;
    // Drop the one-time URL first, so a page restored by the back button cannot reuse it.
    setState({ kind: "stale", reason: t.leaving });
    props.navigate(value.authorizeUrl);
  }
  const refresh = () => void run(load);
  onMount(() => void load());

  const date = (seconds: number) => new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "long" }).format(new Date(seconds * 1000));
  function KeyStep(step: { title: string; help: string; action: string; value: Authorization | Pending; disabled?: boolean; onAction(): void }): JSX.Element {
    return <section><h2>{step.title}</h2>
      <dl><dt>{t.fingerprint}</dt><dd><code>{step.value.fingerprint}</code></dd><dt>{t.expires}</dt><dd>{date(step.value.expiresAt)}</dd></dl>
      <p>{step.help}</p><p>{t.scope}</p>
      <Show when={elapsed()}><p role="alert">{t.expired}</p></Show>
      <div class="actions"><button type="button" disabled={busy() || elapsed() || step.disabled} on:click={() => step.onAction()}>{step.action}</button>
        <button type="button" disabled={busy()} on:click={refresh}>{t.refresh}</button></div>
    </section>;
  }
  function StepView(view: { registrations: readonly Registration[]; step: Step }): JSX.Element {
    const step = view.step;
    switch (step.kind) {
      case "registered": return null;
      case "authorize": return <KeyStep title={t.authorizeTitle} help={t.authorizeHelp} action={t.authorize} value={step.value} onAction={() => leave(step.value)} />;
      case "confirm": return <>
        <Show when={!supported()}><p role="alert">{t.unsupported}</p></Show>
        <KeyStep title={t.confirmTitle} help={t.confirmHelp} action={t.confirm} value={step.value} disabled={!supported()} onAction={() => void confirm(step.value)} />
      </>;
      case "start": return <section><h2>{t.start}</h2>
        <p>{t.scope}</p><p>{t.sync}</p><p>{t.leftover}</p>
        <Show when={supported()} fallback={<p role="alert">{t.unsupported}</p>}>
          <button type="button" disabled={busy()} on:click={() => void register(view.registrations)}>{t.add}</button>
        </Show>
      </section>;
    }
  }
  return <section><h1>{t.title}</h1>
    <div ref={status} role="status" tabIndex={-1}>
      <Show when={message()}><p>{message()}</p></Show>
      <Show when={reason()}><p>{reason()}</p></Show>
      <Show when={state().kind === "loading"}><p>{t.loading}</p></Show>
      <Show when={busy() && state().kind === "ready"}><p>{t.working}</p></Show>
    </div>
    <Show when={reason()}><button type="button" disabled={busy()} on:click={refresh}>{t.refresh}</button></Show>
    <Show when={ready()} keyed>{value => <>
      <Show when={value.registrations.length} fallback={<p>{t.empty}</p>}><ul><For each={value.registrations}>{row => <li>
        <strong><code>{row.id}</code></strong> · {row.revokedAt === null ? t.active : t.inactive}
        <details><summary>{t.details}</summary><dl>
          <Show when={row.fingerprint}><dt>{t.fingerprint}</dt><dd><code>{row.fingerprint}</code></dd></Show>
          <dt>{t.created}</dt><dd>{date(row.createdAt)}</dd>
          <Show when={row.revokedAt !== null}><dt>{t.revoked}</dt><dd>{date(row.revokedAt!)}</dd></Show></dl>
          <Show when={row.revokedAt === null}><button type="button" disabled={busy()} on:click={() => { setConsent(false); setRemoving(row); }}>{t.remove}</button></Show>
        </details></li>}</For></ul></Show>
      <StepView registrations={value.registrations} step={value.step} />
    </>}</Show>
    <Show when={removing()} keyed>{row => <Drawer title={t.remove} busy={busy()} onClose={() => { if (!busy()) setRemoving(null); }}>
      <dl><dt>{t.id}</dt><dd><code>{row.id}</code></dd><dt>{t.fingerprint}</dt><dd><code>{row.fingerprint}</code></dd></dl>
      <p>{t.removeImpact}</p>
      <label><input type="checkbox" checked={consent()} disabled={busy()} on:change={event => setConsent(event.currentTarget.checked)} />{t.removeConsent}</label>
      <button type="button" disabled={busy() || !consent()} on:click={() => { if (consent()) void remove(row.id); }}>{t.confirmRemove}</button>
      <button type="button" disabled={busy()} on:click={() => setRemoving(null)}>{t.cancel}</button>
    </Drawer>}</Show>
  </section>;
}
