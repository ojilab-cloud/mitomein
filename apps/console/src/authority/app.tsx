import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { ApiError } from "../requests/api.js";
import { Drawer } from "../components/drawer/index.js";
import type { GithubApi } from "../github/api.js";
import type { GithubInstallation } from "../github/model.js";
import type { AuthorityApi } from "./api.js";
import { allowsPermit, live, operationOf, parseChange, parsePermission, permissionKey, referenced, type AuthorityState, type Change, type DiscoveredPermission, type Mutation, type Permission, type PermissionSet, type Policy, type Proposal } from "./model.js";
import { messages as m, number, time } from "./strings.js";

function Meta(props: { rows: [string, string][] }): JSX.Element { return <dl><For each={props.rows}>{([key, value]) => <><dt>{key}</dt><dd>{value}</dd></>}</For></dl>; }
function Permissions(props: { permissions: Permission[] }): JSX.Element {
  const groups = createMemo(() => Array.from(Map.groupBy(props.permissions, permission => permission.resource)));
  return <dl><For each={groups()}>{([resource, permissions]) => <>
    <dt><code>{resource}</code></dt>
    <dd><code>{permissions.map(permission => permission.operation).join(", ")}</code></dd>
  </>}</For></dl>;
}
function Session(props: { id: string; state: AuthorityState }): JSX.Element { const session = () => props.state.sessions.find(row => row.id === props.id); return <Meta rows={[[m.sessionId, props.id], [m.sessionLabel, session()?.label ?? m.sessionMissing], [m.expires, session() ? time(session()!.expiresAt) : m.sessionMissing]]}/>; }
function PolicyDetails(props: { policy: Omit<Policy, "id" | "createdAt" | "revokedAt">; state: AuthorityState }): JSX.Element {
  const set = () => props.state.sets.find(row => row.id === props.policy.permissionSetId);
  return <><Meta rows={[[m.name, props.policy.name], [m.description, props.policy.description], [m.set, set()?.name ?? m.unknownSet], [m.id, props.policy.permissionSetId], [m.condition, props.policy.condition.kind === "cli" ? m.cli : m.cliSession], [m.rule, props.policy.rule], [m.expires, time(props.policy.expiresAt)], [m.duration, `${number(props.policy.maxGrantDuration)} ${m.seconds}`]]}/><Show when={props.policy.condition.kind === "cli-session"}><Session id={(props.policy.condition as { sessionId: string }).sessionId} state={props.state}/></Show><Show when={set()}>{value => <Permissions permissions={value().permissions}/>}</Show></>;
}
function ChangeDetails(props: { change: Change; state: AuthorityState }): JSX.Element {
  return <Show when={props.change.kind === "policy_create"} fallback={<Show when={props.change.kind === "set_create"} fallback={<TargetDetails change={props.change as Extract<Change, { id: string }>} state={props.state}/>}>
    <SetChangeDetails change={props.change as Extract<Change, { kind: "set_create" }>} />
  </Show>}><PolicyDetails policy={props.change as Extract<Change, { kind: "policy_create" }>} state={props.state}/></Show>;
}
function TargetDetails(props: { change: Extract<Change, { id: string }>; state: AuthorityState }): JSX.Element {
  const policy = () => props.change.kind === "policy_revoke" ? props.state.policies.find(row => row.id === props.change.id) : undefined;
  const set = () => props.change.kind === "set_retire" ? props.state.sets.find(row => row.id === props.change.id) : undefined;
  return <><Meta rows={[[m.target, policy()?.name ?? set()?.name ?? props.change.id], [m.id, props.change.id]]}/>
    <Show when={policy()}>{value => <PolicyDetails policy={value()} state={props.state}/>}</Show>
    <Show when={set()}>{value => <><p>{value().description}</p><Permissions permissions={value().permissions}/></>}</Show>
  </>;
}
function SetChangeDetails(props: { change: Extract<Change, { kind: "set_create" }> }): JSX.Element { return <><Meta rows={[[m.name, props.change.name], [m.description, props.change.description]]}/><Permissions permissions={props.change.permissions}/></>; }
const changeLabel = (change: Change): string => ({ set_create: m.setCreate, set_retire: m.setRetire, policy_create: m.policyCreate, policy_revoke: m.policyRevoke })[change.kind];
type Editor = { kind: "set"; initial?: PermissionSet } | { kind: "policy"; initial?: Policy };
export function PolicyPage(props: { api: AuthorityApi; githubApi: GithubApi; mode?: "policy" | "permission-sets"; onLoggedOut: () => void; onDenied: () => void }): JSX.Element {
  let active = true; let generation = 0; let receivedAt = Date.now();
  const [state, setState] = createSignal<AuthorityState>(); const [catalog, setCatalog] = createSignal<DiscoveredPermission[]>([]); const [installations, setInstallations] = createSignal<GithubInstallation[]>([]);
  const [status, setStatus] = createSignal<string>(m.loading); const [busy, setBusy] = createSignal(false); const [uncertain, setUncertain] = createSignal(false); const [editor, setEditor] = createSignal<Editor>(); const [confirm, setConfirm] = createSignal<Change>();
  const [review, setReview] = createSignal<Proposal>();
  const [discoveryFailed, setDiscoveryFailed] = createSignal(false); const [installationsFailed, setInstallationsFailed] = createSignal(false); const [tick, setTick] = createSignal(Date.now());
  const now = () => { tick(); return (state()?.now ?? 0) + Math.max(0, Math.floor((Date.now() - receivedAt) / 1000)); };
  const current = (): AuthorityState => ({ ...state()!, now: now() });
  const valid = () => active && !!state() && !busy() && !uncertain();
  function denied(error: unknown): boolean { if (!(error instanceof ApiError)) return false; if (error.status === 401 || error.status === 403) { generation++; setState(undefined); setEditor(undefined); setConfirm(undefined); setReview(undefined); if (error.status === 401) props.onLoggedOut(); else props.onDenied(); return true; } return false; }
  async function read(token: number): Promise<boolean> { try { const value = await props.api.read(); if (!active || token !== generation) return false; receivedAt = Date.now(); setTick(receivedAt); setState(value); return true; } catch (error) { if (active && token === generation && !denied(error)) { setState(undefined); setStatus(m.failed); } return false; } }
  async function refresh(): Promise<void> {
    if (!active || busy()) return; const token = ++generation; setBusy(true); setEditor(undefined); setConfirm(undefined); setReview(undefined); setStatus(m.loading);
    try { if (!await read(token)) return; setUncertain(false); setStatus(""); await Promise.all([
      (async () => { try { const value = await props.api.permissions(); if (active && token === generation) { setCatalog(value.flatMap(row => row.levels.map(level => ({ ...row, level })))); setDiscoveryFailed(false); } } catch (error) { if (active && token === generation && !denied(error)) { setCatalog([]); setDiscoveryFailed(true); } } })(),
      (async () => { try { const value = await props.githubApi.installations(); if (active && token === generation) { setInstallations(value.installations.filter(row => row.binding && !row.suspended && !row.removed)); setInstallationsFailed(false); } } catch (error) { if (active && token === generation && !denied(error)) { setInstallations([]); setInstallationsFailed(true); } } })(),
    ]); } finally { if (active) setBusy(false); }
  }
  async function send(body: Mutation): Promise<void> {
    if (!valid()) return; const token = generation; const snapshot = structuredClone(body); setBusy(true);
    try { await props.api.mutate(snapshot); if (!active || token !== generation) return; setEditor(undefined); setConfirm(undefined); setReview(undefined); setStatus(m.saved); await read(token); }
    catch (error) { if (!active || token !== generation || denied(error)) return; if (error instanceof ApiError && error.status === 400) setStatus(m.invalid); else if (error instanceof ApiError && error.status === 409) { setEditor(undefined); setConfirm(undefined); setReview(undefined); setStatus(m.conflict); await read(token); } else { setUncertain(true); setEditor(undefined); setConfirm(undefined); setReview(undefined); setStatus(m.unknown); } }
    finally { if (active) setBusy(false); }
  }
  const open = (value: Editor): void => { if (valid()) { setConfirm(undefined); setReview(undefined); setEditor(value); setStatus(""); } };
  const proposalAvailable = (proposal: Proposal): boolean => proposal.expiresAt > now() && !!state()?.sessions.some(session => session.id === proposal.sessionId && session.expiresAt > now());
  onMount(() => { void refresh(); });
  createEffect(() => { const snapshot = state(); if (!snapshot) return; const instant = now(); const deadlines = [...snapshot.sessions.map(row => row.expiresAt), ...snapshot.proposals.map(row => row.expiresAt), ...snapshot.policies.flatMap(row => row.expiresAt === null ? [] : [row.expiresAt])].filter(deadline => deadline > instant); if (!deadlines.length) return; const timer = setTimeout(() => setTick(Date.now()), Math.min(2147483647, (Math.min(...deadlines) - instant) * 1000 + 10)); onCleanup(() => clearTimeout(timer)); });
  onCleanup(() => { active = false; generation++; });
  return <section class="authority-screen"><header class="toolbar"><h1>{props.mode === "permission-sets" ? m.sets : m.policies}</h1><button type="button" disabled={busy()} on:click={() => void refresh()}>{m.refresh}</button></header><p role="status" aria-live="polite">{status()}</p>
    <Show when={state()}>{value => <>
      <Show when={discoveryFailed()}><p>{m.discoveryFailed}</p></Show><Show when={installationsFailed()}><p>{m.installationsFailed}</p></Show>
      <fieldset disabled={busy() || uncertain()}>
      <button type="button" on:click={() => open({ kind: props.mode === "permission-sets" ? "set" : "policy" })}>{props.mode === "permission-sets" ? m.createSet : m.createPolicy}</button>
      <Show when={props.mode === "permission-sets"} fallback={<ul class="summary-list"><For each={value().policies} fallback={<li>{m.noPolicies}</li>}>{policy => <li><article class="summary-row" data-policy-id={policy.id}>
        <h2 class="summary-title">{policy.name}</h2><span class="status-chip">{policy.revokedAt !== null ? m.revoked : live(policy, now()) ? m.active : m.expired}</span><p class="summary-meta">{policy.condition.kind === "cli" ? m.cli : m.cliSession} · {policy.rule} · {value().sets.find(set => set.id === policy.permissionSetId)?.name ?? m.unknownSet}</p>
        <details><summary>{m.details}</summary><PolicyDetails policy={policy} state={value()}/><Meta rows={[[m.id, policy.id], [m.created, time(policy.createdAt)]]}/>
        <div class="actions"><button type="button" on:click={() => open({ kind: "policy", initial: structuredClone(policy) })}>{m.clone}</button><button type="button" disabled={!live(policy, now())} on:click={() => { if (valid() && live(policy, now())) { setReview(undefined); setEditor(undefined); setStatus(""); setConfirm({ kind: "policy_revoke", id: policy.id }); } }}>{m.revoke}</button></div></details>
      </article></li>}</For></ul>}>
        <ul class="summary-list"><For each={value().sets} fallback={<li>{m.noSets}</li>}>{set => <li><article class="summary-row" data-set-id={set.id}>
          <h2 class="summary-title">{set.name}</h2><span class="status-chip">{set.retiredAt === null ? m.active : m.retired}</span><p class="summary-meta">{m.permissions}: {number(set.permissions.length)}</p>
          <details><summary>{m.details}</summary><p>{set.description}</p><Permissions permissions={set.permissions}/><Meta rows={[[m.id, set.id], [m.created, time(set.createdAt)]]}/>
          <div class="actions"><button type="button" on:click={() => open({ kind: "set", initial: structuredClone(set) })}>{m.clone}</button><button type="button" disabled={set.retiredAt !== null || referenced(current(), set.id)} on:click={() => { if (valid() && set.retiredAt === null && !referenced(current(), set.id)) { setReview(undefined); setEditor(undefined); setStatus(""); setConfirm({ kind: "set_retire", id: set.id }); } }}>{m.retire}</button></div></details>
        </article></li>}</For></ul>
      </Show>
      <Show when={editor()} keyed>{edit =>
        <Drawer title={edit.kind === "set" ? m.createSet : m.createPolicy} busy={busy()} onClose={() => setEditor(undefined)}>
          <p role="status">{status()}</p>
          <fieldset disabled={busy() || uncertain()}>
            <Show when={edit.kind === "set"} fallback={<PolicyEditor state={current} catalog={catalog()} initial={edit.kind === "policy" ? edit.initial : undefined} valid={valid} save={body => void send(body)} status={setStatus}/>}>
              <SetEditor initial={edit.kind === "set" ? edit.initial : undefined} catalog={catalog()} installations={installations()} valid={valid} save={body => void send(body)} status={setStatus}/>
            </Show>
          </fieldset>
        </Drawer>
      }</Show>
      <Show when={confirm()} keyed>{change =>
        <Drawer title={changeLabel(change)} busy={busy()} onClose={() => setConfirm(undefined)}>
          <p role="status">{status()}</p><ChangeDetails change={change} state={value()}/><p>{m.revokeHelp}</p>
          <div class="actions">
            <button type="button" disabled={!valid()} on:click={() => { if (valid() && confirm() === change) void send(change); }}>{m.confirm}</button>
            <button type="button" disabled={busy()} on:click={() => setConfirm(undefined)}>{m.cancel}</button>
          </div>
        </Drawer>
      }</Show>
      <Show when={value().proposals.length > 0}><section><h2>{m.proposals}</h2><ul class="summary-list"><For each={value().proposals}>{proposal => <li class="summary-row" data-proposal-id={proposal.id}><span class="summary-title">{changeLabel(proposal.change)} · {"name" in proposal.change ? proposal.change.name : proposal.change.id}</span><p class="summary-meta">{time(proposal.expiresAt)}</p><button type="button" on:click={() => { if (valid()) { setEditor(undefined); setConfirm(undefined); setStatus(""); setReview(structuredClone(proposal)); } }}>{m.review}</button></li>}</For></ul></section></Show>
      <Show when={review()} keyed>{proposal =>
        <Drawer title={m.proposal} busy={busy()} onClose={() => setReview(undefined)}>
          <p role="status">{status()}</p><Session id={proposal.sessionId} state={value()}/>
          <Meta rows={[[m.id, proposal.id], [m.expires, time(proposal.expiresAt)], [m.operation, changeLabel(proposal.change)]]}/>
          <ChangeDetails change={proposal.change} state={value()}/>
          <button type="button" disabled={!valid() || !proposalAvailable(proposal)} on:click={event => {
            if (event.currentTarget.isConnected && review() === proposal && valid() && proposalAvailable(proposal)) void send({ kind: "proposal_accept", proposalId: proposal.id });
          }}>{m.accept}</button>
        </Drawer>
      }</Show>
      </fieldset>
    </>}</Show>
  </section>;
}

function PolicyEditor(props: { state: () => AuthorityState; catalog: DiscoveredPermission[]; initial?: Policy | undefined; valid: () => boolean; save: (body: Change) => void; status: (value: string) => void }): JSX.Element {
  const initial = props.initial; let active = true; onCleanup(() => { active = false; });
  const [condition, setCondition] = createSignal(initial?.condition.kind ?? "cli"); const [selected, setSelected] = createSignal(initial?.permissionSetId ?? props.state().sets.find(set => set.retiredAt === null)?.id ?? "");
  const set = () => props.state().sets.find(set => set.id === selected() && set.retiredAt === null);
  const permit = () => !!set() && allowsPermit(set()!, props.catalog);
  const sessions = () => props.state().sessions.filter(row => row.expiresAt > props.state().now);
  function submit(event: SubmitEvent): void { event.preventDefault(); if (!active || !props.valid() || !(event.currentTarget as HTMLFormElement).isConnected) return; const data = new FormData(event.currentTarget as HTMLFormElement); try {
    const expires = String(data.get("expiresAt") ?? ""); const expiresAt = expires ? Date.parse(expires) / 1000 : null;
    const sessionId = String(data.get("sessionId") ?? ""); if (!set() || expiresAt !== null && (!Number.isSafeInteger(expiresAt) || expiresAt <= props.state().now) || condition() === "cli-session" && !sessions().some(row => row.id === sessionId)) throw Error();
    const change = parseChange({ kind: "policy_create", name: String(data.get("name")).trim(), description: String(data.get("description")), condition: condition() === "cli" ? { kind: "cli" } : { kind: "cli-session", sessionId }, permissionSetId: selected(), rule: data.get("rule"), expiresAt, maxGrantDuration: Number(data.get("maxGrantDuration")) });
    if (change.kind === "policy_create" && change.rule === "Permit" && !permit()) { props.status(m.mandatory); return; } props.save(change);
  } catch { props.status(m.invalid); } }
  const localDate = (seconds: number | null | undefined): string => { if (seconds == null) return ""; const date = new Date(seconds * 1000); return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 19); };
  return <form on:submit={submit}><label>{m.name}<input name="name" required maxlength="100" value={initial ? `${initial.name} (${m.clone})`.slice(0, 100) : ""}/></label><label>{m.description}<textarea name="description" maxlength="500" value={initial?.description ?? ""}/></label>
    <label>{m.set}<select name="permissionSetId" required value={selected()} on:change={event => setSelected(event.currentTarget.value)}><For each={props.state().sets.filter(set => set.retiredAt === null)}>{set => <option value={set.id}>{set.name} · {set.id}</option>}</For></select></label><Show when={set()} fallback={<p>{m.noSets}</p>}>{value => <Permissions permissions={value().permissions}/>}</Show>
    <label>{m.condition}<select name="condition" value={condition()} on:change={event => setCondition(event.currentTarget.value as "cli" | "cli-session")}><option value="cli">{m.allCli}</option><option value="cli-session">{m.cliSession}</option></select></label>
    <Show when={condition() === "cli-session"}><label>{m.session}<select name="sessionId" required value={initial?.condition.kind === "cli-session" ? initial.condition.sessionId : ""}><option value="" disabled>{m.session}</option><For each={sessions()}>{session => <option value={session.id}>{session.label} · {session.id} · {time(session.expiresAt)}</option>}</For></select></label></Show>
    <label>{m.rule}<select name="rule" value={initial?.rule ?? "ApprovalRequest"}><option value="ApprovalRequest">ApprovalRequest</option><option value="Permit" disabled={!permit()}>Permit</option></select></label>
    <label>{m.expiry}<input name="expiresAt" type="datetime-local" step="1" value={localDate(initial?.expiresAt)}/></label><label>{m.duration}<input name="maxGrantDuration" type="number" min="1" max="3600" step="1" required value={initial?.maxGrantDuration ?? 600}/></label><button type="submit" disabled={!set()}>{m.approvePolicy}</button>
  </form>;
}

function SetEditor(props: { initial?: PermissionSet | undefined; catalog: DiscoveredPermission[]; installations: GithubInstallation[]; valid: () => boolean; save: (body: Change) => void; status: (value: string) => void }): JSX.Element {
  let active = true; onCleanup(() => { active = false; }); const [permissions, setPermissions] = createSignal<Permission[]>(structuredClone(props.initial?.permissions ?? [])); const [resource, setResource] = createSignal(""); const [operation, setOperation] = createSignal(""); const [template, setTemplate] = createSignal("read");
  const choices = createMemo(() => props.catalog.filter(row => row.resource === (resource().startsWith("github:organization:") ? "organization" : "repository")));
  const add = (values: Permission[]): void => { if (!active || !props.valid()) return; const next = [...permissions()]; for (const permission of values) if (!next.some(row => permissionKey(row) === permissionKey(permission))) next.push(permission); if (next.length > 256) { props.status(m.invalid); return; } setPermissions(next); };
  function individual(): void { if (!active || !props.valid()) return; try { const permission = parsePermission({ provider: "github", resource: resource(), operation: operation() }); if (!choices().some(row => operationOf(row) === permission.operation)) throw Error(); if (permissions().some(row => permissionKey(row) === permissionKey(permission))) { props.status(m.duplicate); return; } add([permission]); } catch { props.status(m.invalid); } }
  function apply(): void { if (!active || !props.valid()) return; try { const values = choices().filter(row => !row.mandatory && (template() === "read" ? row.level === "read" : ["metadata", "contents", "issues", "pull_requests", "actions", "checks", "statuses"].includes(row.name))).map(row => parsePermission({ provider: "github", resource: resource(), operation: operationOf(row) })); if (!values.length) throw Error(); add(values); } catch { props.status(m.invalid); } }
  function submit(event: SubmitEvent): void { event.preventDefault(); if (!active || !props.valid() || !(event.currentTarget as HTMLFormElement).isConnected) return; const data = new FormData(event.currentTarget as HTMLFormElement); try { if (!permissions().length) { props.status(m.empty); return; } props.save(parseChange({ kind: "set_create", name: String(data.get("name")).trim(), description: String(data.get("description")), permissions: permissions() })); } catch { props.status(m.invalid); } }
  return <form on:submit={submit}><label>{m.name}<input name="name" required maxlength="100" value={props.initial ? `${props.initial.name} (${m.clone})`.slice(0, 100) : ""}/></label><label>{m.description}<textarea name="description" maxlength="500" value={props.initial?.description ?? ""}/></label>
    <For each={permissions()}>{permission => <div class="authority-capability"><code>{permission.resource} · {permission.operation}</code><button type="button" on:click={() => { if (active && props.valid()) setPermissions(permissions().filter(row => row !== permission)); }}>{m.remove}</button></div>}</For>
    <label>{m.resource}<input name="resource" list="delegation-resources" value={resource()} placeholder="github:repository:42" on:input={event => { setResource(event.currentTarget.value); setOperation(""); }}/></label><datalist id="delegation-resources"><For each={props.installations}>{row => <><option value={`github:repositories:${row.accountId}`}>{row.accountLogin}</option><option value={`github:organization:${row.accountId}`}>{row.accountLogin}</option></>}</For></datalist><Show when={resource().startsWith("github:repositories:")}><p>{m.broadHelp}</p></Show>
    <label>{m.operation}<select name="operation" value={operation()} on:change={event => setOperation(event.currentTarget.value)}><option value="" disabled>{m.selectOperation}</option><For each={choices()}>{row => <option value={operationOf(row)}>{operationOf(row)}{row.mandatory ? " · ApprovalRequest" : ""}</option>}</For></select></label><Show when={!choices().length}><p>{m.noPermissions}</p></Show><button type="button" disabled={!operation()} on:click={individual}>{m.add}</button>
    <label>{m.templates}<select value={template()} on:change={event => setTemplate(event.currentTarget.value)}><option value="read">{m.readTemplate}</option><option value="developer">{m.developerTemplate}</option></select></label><button type="button" disabled={!choices().length} on:click={apply}>{m.template}</button><button type="submit">{m.saveSet}</button>
  </form>;
}
