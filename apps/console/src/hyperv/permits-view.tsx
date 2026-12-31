import { createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import type { GithubApi } from "../github/api.js";
import type { GithubInstallation } from "../github/model.js";
import { ApiError } from "../requests/api.js";
import type { Guest } from "./guests-api.js";
import { newPermitId, positive, validPeriod, type ConfirmedRepository, type Permit, type PermitList, type PermitsApi, type PermitTarget } from "./permits-api.js";
import { permitStrings as t } from "./permits-strings.js";

type Panel = { readonly kind: "list" } | { readonly kind: "create" }
  | { readonly kind: "confirm"; readonly target: PermitTarget; readonly repository: ConfirmedRepository; readonly deadline: number }
  | { readonly kind: "withdraw"; readonly permit: Permit };
type Organization = GithubInstallation & { readonly binding: NonNullable<GithubInstallation["binding"]> };
type Row = readonly [string, JSX.Element];

const locale = document.documentElement.lang || "ja";
const dateFormat = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "long" });
const date = (seconds: number) => dateFormat.format(new Date(seconds * 1000));
const durationFormat = new Intl.NumberFormat(locale, { style: "unit", unit: "second", unitDisplay: "long" });
const linked = (row: GithubInstallation): row is Organization => row.binding !== null && !row.suspended && !row.removed;
/** The Broker answers these only when it recorded nothing. Any other failure leaves the outcome unknown. */
const refused = (e: unknown) => e instanceof ApiError && [400, 403, 409].includes(e.status);
const Rows = (props: { rows: readonly Row[] }) => <dl><For each={props.rows}>{([name, value]) => <><dt>{name}</dt><dd>{value}</dd></>}</For></dl>;

export function PermitsDrawer(props: { guest: Guest; api: PermitsApi; githubApi: GithubApi; onClose(): void; onLoggedOut(): void }) {
  const [list, setList] = createSignal<PermitList | null>(null);
  const [state, setState] = createSignal<"loading" | "ready" | "failed">("loading");
  const [panel, setPanel] = createSignal<Panel>({ kind: "list" });
  const [organizations, setOrganizations] = createSignal<readonly Organization[] | "loading" | "failed">("loading");
  const [installation, setInstallation] = createSignal("");
  const [repositoryId, setRepositoryId] = createSignal("");
  const [repository, setRepository] = createSignal<ConfirmedRepository | null>(null);
  const [period, setPeriod] = createSignal("");
  const [ttl, setTtl] = createSignal("");
  const [consents, setConsents] = createSignal<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  const [message, setMessage] = createSignal<{ readonly text: string; readonly id: string } | null>(null);
  let active = true;
  let region: HTMLDivElement | undefined, resolveButton: HTMLButtonElement | undefined, reviewButton: HTMLButtonElement | undefined;
  onCleanup(() => { active = false; });
  const loggedOut = (e: unknown) => { if (e instanceof ApiError && e.status === 401) { props.onLoggedOut(); return true; } return false; };
  const usable = () => props.guest.revokedAt === null && props.guest.hostRevokedAt === null;
  const own = (p: Permit) => p.guest === props.guest.id && p.host === props.guest.host;
  const permits = () => list()?.permits.filter(own) ?? [];
  const limits = () => list()?.limits ?? null;
  const activePermits = () => list()?.permits.filter(p => p.state === "active") ?? [];
  const full = () => { const value = limits(); return value !== null && activePermits().length >= value.maxActive; };
  const creatable = () => usable() && limits() !== null && !full();
  const ready = () => { const value = organizations(); return typeof value === "string" ? null : value; };
  const organization = () => ready()?.find(row => String(row.installationId) === installation());
  const title = () => ({ list: t.title, create: t.createTitle, confirm: t.confirmTitle, withdraw: t.withdrawTitle })[panel().kind];
  function show(next: Panel) { setPanel(next); setConsents(new Set<string>()); setError(""); region?.focus(); }
  function clearRepository() { setRepository(null); setError(""); }
  async function read() {
    if (!active || busy()) return;
    setState("loading");
    try {
      const rows = await props.api.read();
      if (active) { setList(rows); setState("ready"); }
    } catch (e) { if (active && !loggedOut(e)) setState("failed"); }
  }
  async function readOrganizations() {
    setOrganizations("loading");
    try {
      const github = await props.githubApi.installations();
      if (active) setOrganizations(github.installations.filter(linked));
    } catch (e) { if (active && !loggedOut(e)) setOrganizations("failed"); }
  }
  function begin() {
    if (busy() || !creatable()) return;
    setInstallation(""); setRepositoryId(""); setRepository(null); setPeriod(""); setTtl(""); setMessage(null);
    show({ kind: "create" });
    void readOrganizations();
  }
  async function resolve() {
    const row = organization(), id = Number(repositoryId());
    if (busy() || !row || !positive(id)) return;
    clearRepository(); setBusy(true);
    try {
      const found = await props.api.resolve({ organizationId: row.accountId, installationId: row.installationId, repositoryId: id });
      if (active) setRepository(found);
    } catch (e) { if (active && !loggedOut(e)) setError(e instanceof ApiError && e.status === 409 ? t.unresolved : t.resolveFailed); }
    finally { if (active) { setBusy(false); resolveButton?.focus(); } }
  }
  /** Rereads the list so that the deadline starts from the Broker's present time, not this device's clock or an old page. */
  async function review(event: SubmitEvent) {
    event.preventDefault();
    const found = repository(), seconds = Number(period()), maxTtl = Number(ttl());
    if (busy() || !found?.private) return;
    const allowed = () => { const max = limits(); return max !== null && validPeriod(seconds, max.maxDurationSeconds) && validPeriod(maxTtl, max.maxTtl); };
    if (!allowed()) { setError(t.invalid); return; }
    const deadline = performance.now() + seconds * 1000;
    let fresh: PermitList;
    setError(""); setBusy(true);
    try { fresh = await props.api.read(); if (active) setList(fresh); }
    catch (e) { if (active && !loggedOut(e)) { setBusy(false); setError(t.reviewFailed); reviewButton?.focus(); } return; }
    if (!active) return;
    setBusy(false);
    if (!creatable()) { show({ kind: "list" }); return; }
    if (!allowed()) { setError(t.invalid); reviewButton?.focus(); return; }
    show({ kind: "confirm", repository: found, deadline,
      target: { permitId: newPermitId(), host: props.guest.host, guest: props.guest.id, organizationId: found.organizationId, installationId: found.installationId,
        repositoryId: found.repositoryId, bindingId: found.bindingId, githubUserId: found.githubUserId, validUntil: fresh.now + seconds, maxTtl } });
  }
  const consented = (labels: readonly string[]) => labels.every(label => consents().has(label));
  async function mutate(id: string, required: readonly string[], operation: () => Promise<void>, success: string) {
    if (!active || busy() || !consented(required)) return;
    setBusy(true); setMessage(null);
    try { await operation(); if (active) setMessage({ text: success, id }); }
    catch (e) { if (!active || loggedOut(e)) return; setMessage({ text: refused(e) ? t.refused : t.uncertain, id }); }
    finally { if (active) setBusy(false); }
    if (!active) return;
    show({ kind: "list" });
    await read();
  }
  function create(target: PermitTarget, deadline: number) {
    if (performance.now() >= deadline) { setError(t.expired); return; }
    void mutate(target.permitId, t.consents, () => props.api.confirm(target), t.created);
  }
  const guestRows = (): readonly Row[] => [[t.guest, <code>{props.guest.id}</code>], [t.host, <code>{props.guest.host}</code>],
    [t.vm, <code>{props.guest.vm}</code>], [t.workload, <code>{props.guest.workload}</code>]];
  const permitRows = (p: Permit): readonly Row[] => [
    [t.id, <code>{p.id}</code>], [t.issuing, p.confirmation === "explicit-direct-iat-issuance-v2" ? t.issuable : t.notIssuable],
    ...(p.maxIssuances === null ? [] : [[t.maxIssuances, t.attempts(p.maxIssuances)] as const]), [t.permission, t.read], [t.repositoryId, p.repositoryId], [t.organizationId, p.organizationId],
    [t.installationId, p.installationId], [t.bindingId, <code>{p.bindingId}</code>], [t.githubUserId, p.githubUserId],
    [t.validFrom, date(p.validFrom)], [t.validUntil, date(p.validUntil)], [t.maxTtl, durationFormat.format(p.maxTtl)],
    ...(p.revokedAt === null ? [] : [[t.revokedAt, date(p.revokedAt)] as const]),
  ];
  const consentBox = (label: string) => <label><input type="checkbox" checked={consents().has(label)} disabled={busy()} on:change={e => {
    const next = new Set(consents());
    if (e.currentTarget.checked) next.add(label); else next.delete(label);
    setConsents(next);
  }} />{label}</label>;
  onMount(() => void read());

  function List() {
    return <>
      <p>{t.scope}</p><p>{t.issuance}</p><p>{t.tokens}</p><Rows rows={guestRows()} />
      <Show when={state() === "loading"}><p role="status">{t.loading}</p></Show>
      <Show when={state() === "failed"}><p role="alert">{t.failed}</p><button on:click={() => void read()}>{t.retry}</button></Show>
      <Show when={state() === "ready"}>
        <Show when={permits().length} fallback={<p>{t.empty}</p>}><ul><For each={permits()}>{p => <li>
          <strong>{t.repositoryId}: {p.repositoryId}</strong> <span class="status-chip" data-status={p.state}>{t.states[p.state]}</span>
          <p>{t.validUntil}: {date(p.validUntil)}</p>
          <details><summary>{t.details}</summary><Rows rows={permitRows(p)} />
            <Show when={p.revokedAt === null}><button on:click={() => { setMessage(null); show({ kind: "withdraw", permit: p }); }}>{t.withdraw}</button></Show>
          </details></li>}</For></ul></Show>
        <Show when={usable()} fallback={<p>{t.guestUnavailable}</p>}>
          <Show when={limits()} fallback={<p>{t.limitsUnavailable}</p>}>{max => <Show when={full()} fallback={<button on:click={begin}>{t.create}</button>}>
            <p>{t.activeLimit(max().maxActive)}</p>
            <Show when={activePermits().some(p => !own(p))}><p>{t.activeElsewhere}</p>
              <For each={activePermits().filter(p => !own(p))}>{p => <Rows rows={[[t.guest, <code>{p.guest}</code>], [t.repositoryId, p.repositoryId], [t.validUntil, date(p.validUntil)]]} />}</For></Show>
          </Show>}</Show>
        </Show>
        <button on:click={() => void read()}>{t.retry}</button>
      </Show>
    </>;
  }
  function Create() {
    return <>
      <Show when={organizations() === "loading"}><p role="status">{t.candidatesLoading}</p></Show>
      <Show when={organizations() === "failed"}><p role="alert">{t.candidatesFailed}</p><button on:click={() => void readOrganizations()}>{t.retry}</button></Show>
      <Show when={ready()}>{value => <Show when={value().length} fallback={<p>{t.noOrganizations}</p>}>
        <form on:submit={e => void review(e)}><fieldset disabled={busy()}>
          <label>{t.organization}<select required on:change={e => { clearRepository(); setInstallation(e.currentTarget.value); }}>
            <option value="">{t.choose}</option><For each={value()}>{row => <option value={row.installationId} selected={String(row.installationId) === installation()}>{row.accountLogin}</option>}</For></select></label>
          <label>{t.repositoryInput}<input name="repository" required inputmode="numeric" pattern="[1-9][0-9]*" maxlength={16} value={repositoryId()} autocomplete="off" on:input={e => { clearRepository(); setRepositoryId(e.currentTarget.value); }} /></label>
          <button ref={resolveButton} type="button" disabled={!organization() || !positive(Number(repositoryId()))} on:click={() => void resolve()}>{t.resolve}</button>
          <div role="status"><Show when={repository()}>{found => <Rows rows={[[t.organization, found().organizationLogin], [t.repository, <code>{found().repositoryName}</code>], [t.repositoryId, found().repositoryId],
            [t.visibility, found().private ? t.private : t.notPrivate]]} />}</Show><Show when={repository()?.private === false}><p>{t.privateOnly}</p></Show></div>
          <label>{t.periodInput(limits()?.maxDurationSeconds ?? 0)}<input name="period" type="number" min={1} max={limits()?.maxDurationSeconds} step={1} required value={period()} on:input={e => { setPeriod(e.currentTarget.value); setError(""); }} /></label>
          <label>{t.maxTtlInput(limits()?.maxTtl ?? 0)}<input name="max-ttl" type="number" min={1} max={limits()?.maxTtl} step={1} required value={ttl()} aria-describedby="permit-ttl-help" on:input={e => { setTtl(e.currentTarget.value); setError(""); }} /></label>
          <p id="permit-ttl-help">{t.ttlHelp}</p>
          <button ref={reviewButton} disabled={!repository()?.private}>{t.review}</button>
        </fieldset></form>
      </Show>}</Show>
      <button disabled={busy()} on:click={() => show({ kind: "list" })}>{t.cancel}</button>
    </>;
  }
  function Confirm(own: { value: Extract<Panel, { kind: "confirm" }> }) {
    const { target, repository, deadline } = own.value;
    return <>
      <Rows rows={[...guestRows(), [t.permission, t.read], [t.repository, <code>{repository.repositoryName}</code>], [t.repositoryId, target.repositoryId], [t.visibility, t.private], [t.maxIssuances, t.attempts(1)],
        [t.organization, repository.organizationLogin], [t.organizationId, target.organizationId], [t.installationId, target.installationId], [t.bindingId, <code>{target.bindingId}</code>],
        [t.githubUserId, target.githubUserId], [t.validUntil, date(target.validUntil)], [t.maxTtl, durationFormat.format(target.maxTtl)], [t.id, <code>{target.permitId}</code>]]} />
      <p>{t.ttlHelp}</p><p>{t.issuance}</p><p>{t.tokens}</p><For each={t.consents}>{consentBox}</For>
      <button disabled={busy() || !consented(t.consents)} on:click={() => create(target, deadline)}>{t.create}</button>
      <button disabled={busy()} on:click={() => show({ kind: "create" })}>{t.back}</button>
    </>;
  }
  function Withdraw(own: { permit: Permit }) {
    return <>
      <Rows rows={[...guestRows(), ...permitRows(own.permit)]} /><p>{t.withdrawImpact}</p><p>{t.tokens}</p>{consentBox(t.withdrawConsent)}
      <button disabled={busy() || !consented([t.withdrawConsent])} on:click={() => void mutate(own.permit.id, [t.withdrawConsent], () => props.api.withdraw(own.permit.id), t.withdrawn)}>{t.confirmWithdraw}</button>
      <button disabled={busy()} on:click={() => show({ kind: "list" })}>{t.cancel}</button>
    </>;
  }
  function content(p: Panel): JSX.Element {
    switch (p.kind) {
      case "list": return <List />;
      case "create": return <Create />;
      case "confirm": return <Confirm value={p} />;
      case "withdraw": return <Withdraw permit={p.permit} />;
    }
  }
  return <Drawer title={title()} busy={busy()} onClose={() => { if (!busy()) props.onClose(); }}>
    <div role="status"><Show when={message()}>{m => <><p>{m().text}</p><p>{t.id}: <code>{m().id}</code></p></>}</Show></div>
    <div ref={region} role="group" tabindex="-1" aria-label={title()}><Show when={panel()} keyed>{content}</Show></div>
    <Show when={error()}><p role="alert">{error()}</p></Show>
  </Drawer>;
}
