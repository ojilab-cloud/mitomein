import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import { ApiError } from "../requests/api.js";
import { inspectPacket, type Challenge, type Host, type HostsApi } from "./api.js";
import { strings as t } from "./strings.js";
import { guestStrings } from "./guests-strings.js";
import { paths } from "../routes.js";

export function HostsPage(props: { api: HostsApi; onLoggedOut(): void }) {
  const [hosts, setHosts] = createSignal<readonly Host[]>([]);
  const [state, setState] = createSignal<"loading" | "ready" | "failed">("loading");
  const [drawer, setDrawer] = createSignal<"register" | Host | null>(null);
  const [challenge, setChallenge] = createSignal<Challenge | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [message, setMessage] = createSignal("");
  const [packetText, setPacketText] = createSignal("");
  const [candidate, setCandidate] = createSignal<Awaited<ReturnType<typeof inspectPacket>> | null>(null);
  const [expected, setExpected] = createSignal("");
  const [consent, setConsent] = createSignal(false);
  const [invalid, setInvalid] = createSignal(false);
  const [elapsed, setElapsed] = createSignal(false);
  let active = true, revision = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  onCleanup(() => { active = false; revision++; clearTimeout(timer); });
  const expired = (error: unknown) => { if (error instanceof ApiError && error.status === 401) { props.onLoggedOut(); return true; } return false; };
  const timedOut = () => elapsed() || challenge() !== null && Date.now() >= challenge()!.expiresAt * 1000;
  const matched = () => candidate() !== null && /^[a-fA-F0-9]{64}$/.test(expected()) && expected().toLowerCase() === candidate()!.fingerprint;
  function resetCandidate() { revision++; setCandidate(null); setExpected(""); setConsent(false); setInvalid(false); }
  function close() { if (busy()) return; clearTimeout(timer); resetCandidate(); setPacketText(""); setChallenge(null); setDrawer(null); }
  async function read() {
    if (!active || busy()) return;
    setState("loading");
    try { const value = await props.api.read(); if (active) { setHosts(value); setState("ready"); } }
    catch (error) { if (active && !expired(error)) setState("failed"); }
  }
  async function begin() {
    if (!active || busy()) return;
    resetCandidate(); setPacketText(""); setChallenge(null); setDrawer("register"); setBusy(true);
    try { const value = await props.api.challenge(); if (active) {
      setChallenge(value); setElapsed(false); clearTimeout(timer);
      timer = setTimeout(() => setElapsed(true), Math.max(0, value.expiresAt * 1000 - Date.now()));
    } }
    catch (error) { if (active && !expired(error)) { setDrawer(null); setMessage(t.uncertain); } }
    finally { if (active) setBusy(false); }
  }
  async function inspect() {
    const source = challenge();
    if (!source || busy() || timedOut()) return;
    resetCandidate(); const token = revision;
    try { const value = await inspectPacket(packetText(), source); if (active && token === revision) setCandidate(value); }
    catch { if (active && token === revision) setInvalid(true); }
  }
  async function mutate(operation: () => Promise<void>, success: string) {
    if (!active || busy()) return;
    setBusy(true); setMessage("");
    try { await operation(); if (active) setMessage(success); }
    catch (error) { if (active && !expired(error)) setMessage(t.uncertain); }
    finally { if (active) { setBusy(false); close(); setState("failed"); } }
    // Reading after a mutation is safe even when its response was lost. Never resend it.
    if (active) await read();
  }
  onMount(() => void read());
  const date = (seconds: number) => new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "long" }).format(new Date(seconds * 1000));
  return <section><div class="toolbar"><h1>{t.title}</h1><a href={paths["hyperv-guests"]}>{guestStrings.title}</a><button on:click={() => void begin()} disabled={busy()}>{t.add}</button></div>
    <Show when={message()}><p role="status">{message()}</p></Show>
    <Show when={state() === "loading"}><p role="status">{t.loading}</p></Show>
    <Show when={state() === "failed"}><p role="alert">{t.failed}</p><button on:click={() => void read()} disabled={busy()}>{t.retry}</button></Show>
    <Show when={state() === "ready"}><Show when={hosts().length} fallback={<p>{t.empty}</p>}><ul><For each={hosts()}>{host => <li>
      <strong><code>{host.id}</code></strong> · {host.revokedAt === null ? t.active : t.inactive}
      <details><summary>{t.details}</summary><dl><dt>{t.fingerprint}</dt><dd><code>{host.fingerprint}</code></dd><dt>{t.created}</dt><dd>{date(host.createdAt)}</dd>
        <Show when={host.revokedAt !== null}><dt>{t.revoked}</dt><dd>{date(host.revokedAt!)}</dd></Show></dl>
        <Show when={host.revokedAt === null}><button disabled={busy()} on:click={() => { resetCandidate(); setDrawer(host); }}>{t.remove}</button></Show>
      </details></li>}</For></ul></Show></Show>
    <Show when={drawer()} keyed>{target => <Drawer title={target === "register" ? t.add : t.remove} busy={busy()} onClose={close}>
      <Show when={target === "register"} fallback={target !== "register" && <>
        <dl><dt>{t.id}</dt><dd><code>{target.id}</code></dd><dt>{t.fingerprint}</dt><dd><code>{target.fingerprint}</code></dd></dl>
        <p>{t.removeImpact}</p><p>{t.tokens}</p>
        <label><input type="checkbox" checked={consent()} disabled={busy()} on:change={event => setConsent(event.currentTarget.checked)} />{t.removeConsent}</label>
        <button disabled={busy() || !consent()} on:click={() => { if (consent()) void mutate(() => props.api.remove(target.id), t.removed); }}>{t.confirmRemove}</button>
      </>}>
        <p>{t.authority}</p><p>{t.transfer}</p>
        <Show when={challenge()} keyed>{value => <>
          <label>{t.challenge}<textarea readonly rows={6} value={JSON.stringify(value)} /></label><p>{t.expires}: {date(value.expiresAt)}</p>
          <Show when={timedOut()}><p role="alert">{t.expired}</p></Show>
          <fieldset disabled={busy() || timedOut()}>
            <label>{t.packet}<textarea rows={5} value={packetText()} autocomplete="off" spellcheck={false} on:input={event => { resetCandidate(); setPacketText(event.currentTarget.value); }} /></label>
            <button disabled={!packetText() || busy() || timedOut()} on:click={() => void inspect()}>{t.inspect}</button>
            <Show when={invalid()}><p role="alert">{t.invalid}</p></Show>
            <Show when={candidate()} keyed>{value => <>
              <dl><dt>{t.fingerprint}</dt><dd><code>{value.fingerprint}</code></dd></dl><p>{t.compare}</p><p>{t.trust}</p>
              <label>{t.expected}<input value={expected()} autocomplete="off" spellcheck={false} pattern="[a-fA-F0-9]{64}" maxLength={64} on:input={event => { setExpected(event.currentTarget.value); setConsent(false); }} /></label>
              <Show when={expected()}><p role="status">{matched() ? t.match : t.mismatch}</p></Show>
              <label><input type="checkbox" checked={consent()} on:change={event => setConsent(event.currentTarget.checked)} />{t.consent}</label>
              <button disabled={busy() || timedOut() || !matched() || !consent()} on:click={() => {
                if (!timedOut() && matched() && consent()) void mutate(() => props.api.register(value.packet, expected().toLowerCase()), t.registered);
              }}>{t.add}</button>
            </>}</Show>
          </fieldset>
        </>}</Show>
      </Show>
      <button disabled={busy()} on:click={close}>{t.cancel}</button>
    </Drawer>}</Show>
  </section>;
}
