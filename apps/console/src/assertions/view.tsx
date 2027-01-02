import { createMemo, createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import type { GithubApi } from "../github/api.js";
import { ApiError } from "../requests/api.js";
import type { SessionsApi } from "../sessions/api.js";
import type { AssertionsApi, Refusal } from "./api.js";
import { githubReadPolicy, locator, type Act, type Application, type ApplicationPage, type Condition, type Permission, type Policy, type PolicyDraft } from "./model.js";
import { formatAct, formatRow, messages as m, refusals, rules, states, time } from "./strings.js";

type View<T> = { kind: "loading" } | { kind: "ready"; value: T; notice: string } | { kind: "failed"; notice: string };
/** One reading of the Broker's records and the operations on exactly what it showed. An operation
 * is never sent twice: when its outcome is unknown, nothing can be operated until a new reading. */
function createReading<T>(read: () => Promise<T>, onLoggedOut: () => void) {
  const [view, setView] = createSignal<View<T>>({ kind: "loading" });
  const [busy, setBusy] = createSignal(false);
  let active = true, generation = 0;
  onCleanup(() => { active = false; });
  const loggedOut = (error: unknown): boolean => {
    if (!(error instanceof ApiError) || error.status !== 401) return false;
    onLoggedOut();
    return true;
  };
  async function load(notice = ""): Promise<void> {
    const mine = ++generation;
    setView({ kind: "loading" });
    try { const value = await read(); if (active && mine === generation) setView({ kind: "ready", value, notice }); }
    catch (error) { if (active && mine === generation && !loggedOut(error)) setView({ kind: "failed", notice: notice || m.failed }); }
  }
  async function send(operation: () => Promise<Refusal | null>, invalid?: () => void): Promise<void> {
    if (!active || busy() || view().kind !== "ready") return;
    setBusy(true);
    try {
      const refusal = await operation();
      if (active) await load(refusal ? refusals[refusal] : m.saved);
    } catch (error) {
      if (!active || loggedOut(error)) return;
      if (invalid && error instanceof ApiError && error.status === 400) invalid();
      else setView({ kind: "failed", notice: m.uncertain });
    } finally { if (active) setBusy(false); }
  }
  onMount(() => void load());
  return { view, busy, load, send };
}
function Reading<T>(props: { title: string; reading: ReturnType<typeof createReading<T>>; children: (value: T) => JSX.Element }): JSX.Element {
  const { view, busy, load } = props.reading;
  return <section class="authority-screen">
    <header class="toolbar"><h1>{props.title}</h1><button type="button" disabled={busy() || view().kind === "loading"} on:click={() => void load()}>{m.refresh}</button></header>
    <Show when={view()} keyed>{current => <>
      <p role="status">{current.kind === "loading" ? m.loading : current.notice}</p>
      {current.kind === "ready" ? props.children(current.value) : null}
    </>}</Show>
  </section>;
}

function Rows(props: { rows: readonly (readonly [string, string])[] }): JSX.Element {
  return <dl><For each={props.rows}>{([name, value]) => <><dt>{name}</dt><dd>{value}</dd></>}</For></dl>;
}
function Section(props: { title: string; rows: readonly (readonly [string, string])[] }): JSX.Element {
  return <section><h2>{props.title}</h2><Rows rows={props.rows} /></section>;
}
// Each opaque string keeps an element of its own, so that none can pass for another.
const permissionRows = (p: Permission) => [[m.rprv, p.rprv], [m.resource, p.resource], [m.operation, p.operation]] as const;
const conditionRows = (conditions: readonly Condition[]) => conditions.length
  ? conditions.flatMap(c => [[m.conditionType, c.type], [m.conditionValue, c.value]] as const) : [[m.applied, m.none]] as const;
const actRow = (name: string, act: Act | null) => act ? [[name, formatAct(act.sessionId, act.at)] as const] : [];

function DraftContent(props: { draft: PolicyDraft }): JSX.Element {
  const p = props.draft;
  return <><Rows rows={[
    [m.condition, p.condition.kind === "cli" ? m.cli : m.cliSession], ...(p.condition.kind === "cli" ? [] : [[m.session, p.condition.sessionId] as const]),
    [m.rule, rules[p.rule]], [m.validUntil, time(p.validUntil)], ...p.audiences.map(audience => [m.audience, audience] as const),
    ...conditionRows(p.conditions),
  ]} /><ul><For each={p.permissions}>{permission => <li><Rows rows={permissionRows(permission)} /></li>}</For></ul></>;
}
function PolicyContent(props: { policy: Policy }): JSX.Element {
  const p = props.policy;
  return <><DraftContent draft={p} />
    <Rows rows={[[m.id, p.id], ...actRow(m.confirmedAt, p.confirmed), ...actRow(m.withdrawnAt, p.withdrawn)]} /></>;
}
function Withdrawal(props: { title: string; effect: string; busy: boolean; onClose: () => void; onCommit: () => void; children: JSX.Element }): JSX.Element {
  return <Drawer title={props.title} busy={props.busy} onClose={() => { if (!props.busy) props.onClose(); }}>
    {props.children}<Rows rows={[[m.effect, props.effect], [m.exposure, m.exposureDetail]]} />
    <div class="actions"><button type="button" disabled={props.busy} on:click={() => props.onCommit()}>{m.commit}</button>
      <button type="button" disabled={props.busy} on:click={() => props.onClose()}>{m.cancel}</button></div>
  </Drawer>;
}

export function AssertionPoliciesPage(props: { api: AssertionsApi; sessions: SessionsApi; github: Pick<GithubApi, "installations">; onLoggedOut: () => void }): JSX.Element {
  const reading = createReading(() => props.api.policies(), () => props.onLoggedOut());
  return <Reading title={m.policies} reading={reading}>{({ now, policies }) => {
    const [creating, setCreating] = createSignal<"any" | "github" | null>(null);
    const [withdrawing, setWithdrawing] = createSignal<Policy | null>(null);
    const [problem, setProblem] = createSignal("");
    const live = (p: Policy) => !p.withdrawn && (p.validUntil === null || now < p.validUntil);
    const open = (kind: "any" | "github") => { setProblem(""); setCreating(kind); };
    return <>
      <div class="actions"><button type="button" on:click={() => open("any")}>{m.create}</button>
        <button type="button" on:click={() => open("github")}>{m.createGithub}</button></div>
      <ul class="summary-list"><For each={policies} fallback={<li>{m.noPolicies}</li>}>{policy => <li><article class="summary-row">
        <h2 class="summary-title">{policy.audiences.join("\n")}</h2><span class="status-chip">{policy.withdrawn ? m.withdrawn : live(policy) ? m.active : m.expired}</span>
        <p class="summary-meta">{rules[policy.rule]}</p>
        <details><summary>{m.details}</summary><PolicyContent policy={policy} />
          <Show when={!policy.withdrawn}><button type="button" on:click={() => setWithdrawing(policy)}>{m.withdrawPolicy}</button></Show></details>
      </article></li>}</For></ul>
      <Show when={creating()} keyed>{kind => {
        const onInvalid = () => setProblem(kind === "github" ? m.githubInvalid : m.invalid);
        const onConfirm = (draft: PolicyDraft) => { setProblem(""); void reading.send(() => props.api.confirmPolicy(draft), onInvalid); };
        return <Drawer title={kind === "github" ? m.createGithub : m.create} busy={reading.busy()} onClose={() => { if (!reading.busy()) setCreating(null); }}>
          {kind === "github"
            ? <GithubReadForm sessions={props.sessions} github={props.github} now={now} busy={reading.busy()} problem={problem()} onInvalid={onInvalid} onConfirm={onConfirm} />
            : <PolicyForm sessions={props.sessions} now={now} busy={reading.busy()} problem={problem()} onInvalid={onInvalid} onConfirm={onConfirm} />}
        </Drawer>;
      }}</Show>
      <Show when={withdrawing()} keyed>{policy => <Withdrawal title={m.withdrawPolicy} effect={m.policyEffect} busy={reading.busy()}
        onClose={() => setWithdrawing(null)} onCommit={() => void reading.send(() => props.api.withdrawPolicy(policy.id))}><PolicyContent policy={policy} /></Withdrawal>}</Show>
    </>;
  }}</Reading>;
}

/** Every row shown is part of the policy; there is no entry that could be left out unnoticed. */
function FormRows(props: { label: string; initial: 0 | 1; fields: readonly { readonly name: string; readonly label: string; readonly optional?: boolean }[] }): JSX.Element {
  let last = props.initial;
  const [rows, setRows] = createSignal<readonly number[]>(props.initial ? [1] : []);
  return <fieldset><legend>{props.label}</legend>
    <For each={rows()}>{(row, index) => <div role="group" aria-label={formatRow(props.label, index() + 1)}>
      <For each={props.fields}>{field => <label>{field.label}<input name={field.name} required={!field.optional} autocomplete="off" autocapitalize="off" spellcheck={false} /></label>}</For>
      <Show when={rows().length > props.initial}><button type="button" class="secondary" aria-label={`${m.remove}: ${formatRow(props.label, index() + 1)}`}
        on:click={() => setRows(rows().filter(item => item !== row))}>{m.remove}</button></Show>
    </div>}</For>
    <button type="button" class="secondary" aria-label={`${m.add}: ${props.label}`} on:click={() => setRows([...rows(), ++last])}>{m.add}</button>
  </fieldset>;
}
interface FormProps { sessions: SessionsApi; now: number; busy: boolean; problem: string; onInvalid: () => void; onConfirm: (draft: PolicyDraft) => void }
const parseExpiry = (input: string): number | null => input ? Date.parse(input) / 1000 : null;
const acceptable = (validUntil: number | null, now: number): boolean => validUntil === null || Number.isSafeInteger(validUntil) && validUntil > now;
function PolicyForm(props: FormProps): JSX.Element {
  const [kind, setKind] = createSignal("cli");
  const sessions = createCandidates(() => props.sessions.read());
  function submit(event: SubmitEvent): void {
    event.preventDefault();
    if (props.busy) return;
    const data = new FormData(event.currentTarget as HTMLFormElement);
    const all = (name: string) => data.getAll(name).map(String);
    const validUntil = parseExpiry(String(data.get("validUntil") ?? ""));
    const resources = all("resource"), operations = all("operation"), values = all("conditionValue");
    const sessionId = String(data.get("sessionId") ?? "");
    if (!acceptable(validUntil, props.now) || kind() === "cli-session" && !sessionId) { props.onInvalid(); return; }
    props.onConfirm({ condition: kind() === "cli-session" ? { kind: "cli-session", sessionId } : { kind: "cli" }, audiences: all("audience"),
      permissions: all("rprv").map((rprv, i) => ({ rprv, resource: resources[i]!, operation: operations[i]! })),
      conditions: all("conditionType").map((type, i) => ({ type, value: values[i]! })),
      rule: data.get("rule") === "Permit" ? "Permit" : "ApprovalRequest", validUntil });
  }
  return <form on:submit={submit}><p role="alert">{props.problem}</p><fieldset disabled={props.busy}>
    <label>{m.condition}<select name="condition" on:change={event => setKind(event.currentTarget.value)}><option value="cli">{m.cli}</option><option value="cli-session">{m.cliSession}</option></select></label>
    <Show when={kind() === "cli-session"}><Show when={!sessions.failed()} fallback={<p role="status">{m.sessionsFailed}</p>}>
      <label>{m.session}<select name="sessionId" required><option value="">{m.session}</option>
        <For each={sessions.rows()}>{session => <option value={session.id}>{session.label} · {session.id} · {time(session.expiresAt)}</option>}</For></select></label>
    </Show></Show>
    <FormRows label={m.audience} initial={1} fields={[{ name: "audience", label: m.audience }]} />
    <FormRows label={m.permission} initial={1} fields={[{ name: "rprv", label: m.rprv }, { name: "resource", label: m.resource }, { name: "operation", label: m.operation }]} />
    <FormRows label={m.applied} initial={0} fields={[{ name: "conditionType", label: m.conditionType }, { name: "conditionValue", label: m.conditionValue, optional: true }]} />
    <label>{m.rule}<select name="rule"><option value="ApprovalRequest">{rules.ApprovalRequest}</option><option value="Permit">{rules.Permit}</option></select></label>
    <label>{m.expiryInput}<input name="validUntil" type="datetime-local" step="1" /></label>
    <button type="submit">{m.confirm}</button>
  </fieldset></form>;
}
/** Shows the very rule it sends. Nothing is chosen on the delegator's behalf, not even a sole candidate. */
function GithubReadForm(props: FormProps & { github: Pick<GithubApi, "installations"> }): JSX.Element {
  const [bindingId, setBindingId] = createSignal(""), [repositoryId, setRepositoryId] = createSignal("");
  const [sessionId, setSessionId] = createSignal(""), [expiry, setExpiry] = createSignal("");
  const sessions = createCandidates(() => props.sessions.read());
  const installations = createCandidates(async () => (await props.github.installations()).installations
    .flatMap(({ binding, suspended, removed, ...row }) => binding && !suspended && !removed ? [{ ...row, bindingId: binding.id }] : []));
  const draft = createMemo(() => {
    const validUntil = parseExpiry(expiry());
    return acceptable(validUntil, props.now)
      ? githubReadPolicy({ origin: location.origin, bindingId: bindingId(), repositoryId: repositoryId(), sessionId: sessionId(), validUntil }) : null;
  });
  function submit(event: SubmitEvent): void {
    event.preventDefault();
    if (props.busy) return;
    const shown = draft();
    if (shown) props.onConfirm(shown); else props.onInvalid();
  }
  return <form on:submit={submit}><p role="alert">{props.problem}</p><fieldset disabled={props.busy}>
    <Show when={!installations.failed()} fallback={<p role="status">{m.installationsFailed}</p>}>
      <label>{m.installation}<select name="bindingId" required on:change={event => setBindingId(event.currentTarget.value)}><option value="">{m.installation}</option>
        <For each={installations.rows()}>{row => <option value={row.bindingId}>{row.accountLogin} · {m.accountId} {row.accountId} · {m.githubBindingId} {row.bindingId}</option>}</For></select></label>
      <Show when={installations.loaded() && !installations.rows().length}><p role="status">{m.noInstallations}</p></Show>
    </Show>
    <label>{m.repositoryId}<input name="repositoryId" required inputmode="numeric" pattern="[1-9][0-9]*" autocomplete="off" aria-describedby="github-repository-help" on:input={event => setRepositoryId(event.currentTarget.value)} /></label>
    <p id="github-repository-help">{m.repositoryHelp}</p>
    <Show when={!sessions.failed()} fallback={<p role="status">{m.sessionsFailed}</p>}>
      <label>{m.session}<select name="sessionId" required on:change={event => setSessionId(event.currentTarget.value)}><option value="">{m.session}</option>
        <For each={sessions.rows()}>{session => <option value={session.id}>{session.label} · {session.id} · {time(session.expiresAt)}</option>}</For></select></label>
    </Show>
    <label>{m.expiryInput}<input name="validUntil" type="datetime-local" step="1" on:input={event => setExpiry(event.currentTarget.value)} /></label>
    <section><h2>{m.preview}</h2><Show when={draft()} keyed fallback={<p>{m.previewPending}</p>}>{shown => <DraftContent draft={shown} />}</Show>
      <Rows rows={[[m.reach, m.githubReach], [m.approval, m.githubApproval], [m.tokenLife, m.githubTokenLife], [m.separate, m.githubSeparate]]} /></section>
    <button type="submit">{m.confirm}</button>
  </fieldset></form>;
}
function createCandidates<T>(read: () => Promise<readonly T[]>) {
  const [rows, setRows] = createSignal<readonly T[]>([]);
  const [loaded, setLoaded] = createSignal(false);
  const [failed, setFailed] = createSignal(false);
  let active = true;
  onCleanup(() => { active = false; });
  onMount(() => void read().then(value => { if (active) { setRows(value); setLoaded(true); } }, () => { if (active) setFailed(true); }));
  return { rows, loaded, failed };
}

export function AssertionApplicationsPage(props: { api: AssertionsApi; list: "pending" | "history"; onLoggedOut: () => void }): JSX.Element {
  let before: string | undefined;
  const reading = createReading<ApplicationPage>(() => props.list === "pending" ? props.api.pending() : props.api.history(before), () => props.onLoggedOut());
  return <Reading title={m[props.list]} reading={reading}>{({ applications, next }) => <>
    <ul class="summary-list"><For each={applications} fallback={<li>{m.noApplications}</li>}>{item => <li class="summary-row">
      <a class="summary-title" href={locator(item.id)}>{item.audience}</a><span class="status-chip" data-status={item.state}>{states[item.state]}</span>
      <p class="summary-meta">{m.receivedAt}: {time(item.receivedAt)}</p>
    </li>}</For></ul>
    <Show when={next}>{cursor => <button type="button" on:click={() => { before = cursor(); void reading.load(); }}>{m.next}</button>}</Show>
  </>}</Reading>;
}

export function AssertionReviewPage(props: { api: AssertionsApi; id: string; onLoggedOut: () => void }): JSX.Element {
  const reading = createReading<Application>(() => props.api.review(props.id), () => props.onLoggedOut());
  return <Reading title={m.review} reading={reading}>{shown => {
    const [withdrawing, setWithdrawing] = createSignal(false);
    const { verified: v, declared: d, decision } = shown;
    const decide = (action: "approve" | "reject") => void reading.send(() => props.api.decide(shown.id, action, shown.reviewHash));
    return <article><p class="status-chip" data-status={shown.state}>{states[shown.state]}</p>
      <Section title={m.verified} rows={[[m.principal, v.principal], [m.delegator, v.delegator], [m.method, v.method], [m.bindingId, v.bindingId], [m.keyThumbprint, v.keyThumbprint]]} />
      <section><h2>{m.requested}</h2><Rows rows={[[m.audience, shown.audience]]} /><ul><For each={shown.requests}>{({ permission, conditions, policy }) => <li><Rows rows={[
        ...permissionRows(permission), ...conditionRows(conditions),
        ...(policy ? [[m.basis, rules[policy.rule]], [m.policyId, policy.id], [m.validUntil, time(policy.validUntil)], ...actRow(m.withdrawnAt, policy.withdrawn)] as const : [[m.basis, m.noBasis]] as const),
      ]} /></li>}</For></ul></section>
      <Section title={m.limits} rows={[[m.scope, m.thisApplicationOnly], [m.receivedAt, time(shown.receivedAt)], [m.expiresAt, time(shown.expiresAt)], [m.exposure, m.exposureDetail]]} />
      <Section title={m.declared} rows={[[m.intent, d.intent ?? m.noIntent], [m.applicationId, d.applicationId]]} />
      <Show when={decision}>{made => <Section title={m.trail} rows={[[m.decidedAt, `${states[made().outcome]} / ${formatAct(made().sessionId, made().at)}`], ...actRow(m.withdrawnAt, made().withdrawn)]} />}</Show>
      <details><summary>{m.identifiers}</summary><Rows rows={[[m.id, shown.id], [m.reviewHash, shown.reviewHash]]} /></details>
      <Show when={shown.state === "pending"}><div class="actions">
        <button type="button" disabled={reading.busy()} on:click={() => decide("approve")}>{m.approve}</button>
        <button type="button" class="secondary" disabled={reading.busy()} on:click={() => decide("reject")}>{m.reject}</button></div></Show>
      <Show when={shown.state === "approved"}><button type="button" class="secondary" on:click={() => setWithdrawing(true)}>{m.withdrawApproval}</button></Show>
      <Show when={withdrawing()}><Withdrawal title={m.withdrawApproval} effect={m.approvalEffect} busy={reading.busy()} onClose={() => setWithdrawing(false)}
        onCommit={() => void reading.send(() => props.api.withdrawApproval(shown.id))}><Rows rows={[[m.id, shown.id], [m.principal, v.principal], [m.audience, shown.audience]]} />
        <ul><For each={shown.requests}>{({ permission }) => <li><Rows rows={permissionRows(permission)} /></li>}</For></ul></Withdrawal></Show>
    </article>;
  }}</Reading>;
}
