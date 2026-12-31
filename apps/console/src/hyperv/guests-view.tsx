import { createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import type { GithubApi } from "../github/api.js";
import { ApiError } from "../requests/api.js";
import { paths } from "../routes.js";
import type { Challenge, Host, HostsApi } from "./api.js";
import { guestCliChallenge, readGuestPackets, validGuestTarget, type Guest, type GuestTarget, type GuestsApi } from "./guests-api.js";
import { guestStrings as t } from "./guests-strings.js";
import type { PermitsApi } from "./permits-api.js";
import { permitStrings } from "./permits-strings.js";
import { PermitsDrawer } from "./permits-view.js";
import type { VerificationsApi } from "./verifications-api.js";
import { verificationStrings } from "./verifications-strings.js";
import { VerificationsDrawer } from "./verifications-view.js";

export function GuestsPage(props: { api: GuestsApi; hostsApi: HostsApi; permitsApi: PermitsApi; verificationsApi: VerificationsApi; githubApi: GithubApi; onLoggedOut(): void }) {
  const [guests, setGuests] = createSignal<readonly Guest[]>([]);
  const [hosts, setHosts] = createSignal<readonly Host[]>([]);
  const [state, setState] = createSignal<"loading" | "ready" | "failed">("loading");
  const [drawer, setDrawer] = createSignal<"register" | Guest | null>(null);
  const [permitsGuest, setPermitsGuest] = createSignal<Guest | null>(null);
  const [verifying, setVerifying] = createSignal(false);
  const [host, setHost] = createSignal("");
  const [vm, setVm] = createSignal("");
  const [uid, setUid] = createSignal("");
  const [workload, setWorkload] = createSignal("");
  const [thumbprint, setThumbprint] = createSignal("");
  const [fixed, setFixed] = createSignal<{ readonly target: GuestTarget; readonly hostFingerprint: string; readonly challenge: Challenge } | null>(null);
  const [pop, setPop] = createSignal("");
  const [observation, setObservation] = createSignal("");
  const [consent, setConsent] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [invalid, setInvalid] = createSignal(false);
  const [challengeFailed, setChallengeFailed] = createSignal(false);
  const [message, setMessage] = createSignal("");
  const [elapsed, setElapsed] = createSignal(false);
  let active = true;
  let hostSelect: HTMLSelectElement | undefined, prepareButton: HTMLButtonElement | undefined, fixedTarget: HTMLElement | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  onCleanup(() => { active = false; clearTimeout(timer); });
  const loggedOut = (error: unknown) => { if (error instanceof ApiError && error.status === 401) { props.onLoggedOut(); return true; } return false; };
  const date = (seconds: number) => new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "long" }).format(new Date(seconds * 1000));
  const selected = () => hosts().find(h => h.id === host() && h.revokedAt === null);
  const expired = () => elapsed() || fixed() !== null && Date.now() >= fixed()!.challenge.expiresAt * 1000;
  function clearProofs() { setPop(""); setObservation(""); setConsent(false); setInvalid(false); setChallengeFailed(false); }
  function edit() { clearTimeout(timer); setFixed(null); clearProofs(); }
  function close() { if (busy()) return; edit(); setDrawer(null); }
  function begin() { if (busy()) return; edit(); setHost(""); setVm(""); setUid(""); setWorkload(""); setThumbprint(""); setDrawer("register"); }
  async function read() {
    if (!active || busy()) return;
    setState("loading");
    try { const [g, h] = await Promise.all([props.api.read(), props.hostsApi.read()]); if (active) { setGuests(g); setHosts(h); setState("ready"); } }
    catch (error) { if (active && !loggedOut(error)) setState("failed"); }
  }
  async function prepare(event: SubmitEvent) {
    event.preventDefault();
    if (!active || busy() || fixed()) return;
    const target = { host: host(), vm: vm(), uid: Number(uid()), workload: workload(), thumbprint: thumbprint() };
    const parent = selected();
    if (!parent || !/^(0|[1-9]\d{0,9})$/.test(uid()) || !validGuestTarget(target)) { setInvalid(true); return; }
    setBusy(true); setInvalid(false); setChallengeFailed(false); setMessage("");
    try { const challenge = await props.api.challenge(target); if (active) {
      setElapsed(false); setFixed({ target, hostFingerprint: parent.fingerprint, challenge });
      timer = setTimeout(() => setElapsed(true), Math.max(0, challenge.expiresAt * 1000 - Date.now()));
    } }
    // Issuing never registers a guest, but even a 409 does not prove that no challenge was stored.
    catch (error) { if (active && !loggedOut(error)) setChallengeFailed(true); }
    finally { if (active) { setBusy(false); (fixed() ? fixedTarget : prepareButton)?.focus(); } }
  }
  async function mutate(operation: () => Promise<void>, success: string) {
    if (!active || busy()) return;
    setBusy(true); setMessage("");
    try { await operation(); if (active) setMessage(success); }
    catch (error) { if (active && !loggedOut(error)) setMessage(t.uncertain); }
    finally { if (active) { setBusy(false); close(); setState("failed"); } }
    if (active) await read();
  }
  function register() {
    const f = fixed();
    if (!f || busy() || expired() || !consent()) return;
    try { const p = readGuestPackets(pop(), observation(), f.target);
      void mutate(() => props.api.register(f.target, f.challenge, p.pop, p.observation), t.registered);
    } catch { setInvalid(true); setConsent(false); }
  }
  onMount(() => void read());
  return <section><div class="toolbar"><h1>{t.title}</h1><a href={paths["hyperv-hosts"]}>{t.hosts}</a><button disabled={busy()} on:click={() => setVerifying(true)}>{verificationStrings.title}</button><button disabled={busy() || state() !== "ready"} on:click={begin}>{t.add}</button></div>
    <Show when={message()}><p role="status">{message()}</p></Show>
    <Show when={state() === "loading"}><p role="status">{t.loading}</p></Show>
    <Show when={state() === "failed"}><p role="alert">{t.failed}</p><button on:click={() => void read()}>{t.retry}</button></Show>
    <Show when={state() === "ready"}><Show when={guests().length} fallback={<p>{t.empty}</p>}><ul><For each={guests()}>{g => <li>
      <strong><code>{g.id}</code></strong> · {g.revokedAt !== null ? t.revoked : g.hostRevokedAt !== null ? t.parentRevoked : t.active}
      <details><summary>{t.details}</summary><dl><dt>{t.host}</dt><dd><code>{g.host}</code></dd><dt>{t.vm}</dt><dd><code>{g.vm}</code></dd>
        <dt>{t.uid}</dt><dd>{g.uid}</dd><dt>{t.workload}</dt><dd><code>{g.workload}</code></dd><dt>{t.savedThumbprint}</dt><dd><code>{g.thumbprint}</code></dd><dt>{t.created}</dt><dd>{date(g.createdAt)}</dd></dl>
        <Show when={g.hostRevokedAt !== null}><p>{t.parentRevoked}</p></Show>
        <div class="actions">
          <button disabled={busy()} on:click={() => setPermitsGuest(g)}>{permitStrings.title}</button>
          <Show when={g.revokedAt === null}><button disabled={busy()} on:click={() => { edit(); setDrawer(g); }}>{t.remove}</button></Show>
        </div>
      </details></li>}</For></ul></Show></Show>
    <Show when={verifying()}><VerificationsDrawer api={props.verificationsApi} onClose={() => setVerifying(false)} onLoggedOut={props.onLoggedOut} /></Show>
    <Show when={permitsGuest()} keyed>{g => <PermitsDrawer guest={g} api={props.permitsApi} githubApi={props.githubApi} onClose={() => setPermitsGuest(null)} onLoggedOut={props.onLoggedOut} />}</Show>
    <Show when={drawer()} keyed>{d => <Drawer title={d === "register" ? t.add : t.remove} busy={busy()} onClose={close}>
      <Show when={d === "register"} fallback={d !== "register" && <>
        <dl><dt>{t.id}</dt><dd><code>{d.id}</code></dd><dt>{t.host}</dt><dd><code>{d.host}</code></dd><dt>{t.vm}</dt><dd><code>{d.vm}</code></dd><dt>{t.uid}</dt><dd>{d.uid}</dd><dt>{t.workload}</dt><dd><code>{d.workload}</code></dd></dl>
        <p>{t.removeImpact}</p><label><input type="checkbox" checked={consent()} disabled={busy()} on:change={e => setConsent(e.currentTarget.checked)} />{t.removeConsent}</label>
        <button disabled={busy() || !consent()} on:click={() => { if (consent()) void mutate(() => props.api.remove(d.id), t.removed); }}>{t.confirmRemove}</button>
      </>}>
        <p>{t.authority}</p><p>{t.mapping}</p><p>{t.service}</p>
        <Show when={!fixed()}><form on:submit={event => void prepare(event)}><fieldset disabled={busy()}>
          <label for="guest-host">{t.host}</label><select ref={hostSelect} id="guest-host" required value={host()} on:change={e => { clearProofs(); setHost(e.currentTarget.value); }}><option value="">{t.choose}</option><For each={hosts().filter(h => h.revokedAt === null)}>{h => <option value={h.id}>{h.id}</option>}</For></select>
          <Show when={selected()} keyed>{h => <dl><dt>{t.hostFingerprint}</dt><dd><code>{h.fingerprint}</code></dd></dl>}</Show>
          <label>{t.vm}<input required maxlength={256} value={vm()} autocomplete="off" on:input={e => { clearProofs(); setVm(e.currentTarget.value); }} /></label>
          <label>{t.uid}<input required inputmode="numeric" pattern="(0|[1-9][0-9]{0,9})" maxlength={10} value={uid()} autocomplete="off" on:input={e => { clearProofs(); setUid(e.currentTarget.value); }} /></label>
          <label>{t.workload}<input required maxlength={256} value={workload()} autocomplete="off" on:input={e => { clearProofs(); setWorkload(e.currentTarget.value); }} /></label>
          <label>{t.thumbprint}<input required maxlength={43} value={thumbprint()} autocomplete="off" spellcheck={false} on:input={e => { clearProofs(); setThumbprint(e.currentTarget.value); }} /></label>
          <Show when={challengeFailed()}><p role="alert">{t.challengeFailed}</p></Show>
          <button ref={prepareButton} disabled={busy() || !selected()}>{t.prepare}</button>
        </fieldset></form></Show>
        <Show when={!hosts().some(h => h.revokedAt === null)}><p>{t.noHosts}</p></Show>
        <Show when={fixed()} keyed>{f => <>
          <section ref={fixedTarget} tabindex="-1" aria-label={t.fixedTarget}><dl><dt>{t.host}</dt><dd><code>{f.target.host}</code></dd>
            <dt>{t.hostFingerprint}</dt><dd><code>{f.hostFingerprint}</code></dd><dt>{t.vm}</dt><dd><code>{f.target.vm}</code></dd>
            <dt>{t.uid}</dt><dd><code>{f.target.uid}</code></dd><dt>{t.workload}</dt><dd><code>{f.target.workload}</code></dd>
            <dt>{t.thumbprint}</dt><dd><code>{f.target.thumbprint}</code></dd></dl></section>
          <label>{t.challenge}<textarea readonly rows={7} value={JSON.stringify(guestCliChallenge(f.target, f.challenge))} /></label><p>{t.expires}: {date(f.challenge.expiresAt)}</p>
          <button disabled={busy()} on:click={() => { edit(); hostSelect?.focus(); }}>{t.edit}</button>
          <Show when={expired()}><p role="alert">{t.expired}</p></Show>
          <fieldset disabled={busy() || expired()}>
            <label>{t.pop}<textarea rows={5} maxlength={22000} value={pop()} autocomplete="off" spellcheck={false} on:input={e => { setPop(e.currentTarget.value); setConsent(false); setInvalid(false); }} /></label>
            <label>{t.observation}<textarea rows={5} maxlength={6000} value={observation()} autocomplete="off" spellcheck={false} on:input={e => { setObservation(e.currentTarget.value); setConsent(false); setInvalid(false); }} /></label>
            <label><input type="checkbox" checked={consent()} on:change={e => setConsent(e.currentTarget.checked)} />{t.consent}</label>
            <button disabled={busy() || expired() || !consent() || !pop() || !observation()} on:click={register}>{t.add}</button>
          </fieldset>
        </>}</Show>
        <Show when={invalid()}><p role="alert">{t.invalid}</p></Show>
      </Show><button disabled={busy()} on:click={close}>{t.cancel}</button>
    </Drawer>}</Show>
  </section>;
}
