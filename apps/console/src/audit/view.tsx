import { createSignal, For, onCleanup, Show } from "solid-js";
import { ApiError } from "../requests/api.js";
import { parseHistory, parseTrail, type parseGrounds, type Audit } from "./model.js";
import { formatActor, formatCliSession, formatIssuanceCount, messages as m, outcomes, requestStates, revocations, states } from "./messages.js";

const date = new Intl.DateTimeFormat("ja-JP", { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" });
const time = (value: number | null) => value === null ? m.unavailable : `${date.format(value * 1000)} UTC`;
const actor = (value: { humanId: string; sessionId: string; at: number } | null) => value === null ? m.unavailable
  : formatActor(value.humanId, value.sessionId, time(value.at));
function Capabilities(props: { rows: readonly { resource: string; operation: string }[] }) {
  return <ul><For each={props.rows}>{row => <li><code>{row.resource}</code> · <code>{row.operation}</code></li>}</For></ul>;
}
export function Grounds(props: { rows: ReturnType<typeof parseGrounds> }) {
  return <ul><For each={props.rows}>{g => <li><dl>
    <dt>{m.issuer}</dt><dd>{g.issuer}</dd><dt>{m.delegationId}</dt><dd>{g.delegationId}</dd>
    <dt>{m.requestId}</dt><dd>{g.requestId}</dd><dt>{m.policyId}</dt><dd>{g.policyId}</dd>
    <dt>{m.individualApproval}</dt><dd>{g.approvalBasis === null ? m.unavailable : g.approvalBasis === "approved" ? m.approved : m.permitApproval}</dd>
    <dt>{m.providerRequirement}</dt><dd>{g.approvalRequired ? m.required : m.notRequired}</dd>
    <dt>{m.provider}</dt><dd>{g.permission.rprv}</dd><dt>{m.resource}</dt><dd>{g.permission.resource}</dd>
    <dt>{m.operation}</dt><dd>{g.permission.operation}</dd>
  </dl></li>}</For></ul>;
}
export function AuditEvidence(props: { data: ReturnType<typeof parseTrail>; issuanceId?: string }) {
  const a = props.data;
  if ("kind" in a) return <><p>{m.history}</p><Grounds rows={a.grounds} /><p>{m.authority}</p>
    <Issuances rows={[a.issuance]} selected={a.issuance.id} /></>;
  return <>
    <p>{m.history}</p>
    <details><summary>{m.original}</summary>
      <dl><dt>{m.requestId}</dt><dd>{a.request.id}</dd><dt>{m.contentHash}</dt><dd>{a.request.contentHash}</dd>
        <dt>{m.requestTime}</dt><dd>{time(a.request.createdAt)}</dd><dt>{m.workload}</dt><dd>{a.request.workload}</dd>
        <dt>{m.delegator}</dt><dd>{a.request.delegator}</dd><dt>{m.receiver}</dt><dd>{a.request.recipient}</dd></dl>
      <h3>{m.self}</h3><dl><dt>{m.intent}</dt><dd><bdi>{a.request.intent}</bdi></dd><dt>{m.environment}</dt><dd><bdi>{a.request.environment}</bdi></dd></dl>
      <h3>{m.verified}</h3><Show when={a.request.github} fallback={<p>{m.unavailable}</p>}>{scope => <dl>
        <dt>{m.installation}</dt><dd>{scope().installationId} / {scope().organizationId}</dd>
        <dt>{m.repositories}</dt><dd>{scope().repositoryIds.join(", ")}</dd>
        <dt>{m.permissions}</dt><dd>{Object.entries(scope().permissions).map(([k, v]) => `${k}:${v}`).join(", ")}</dd>
      </dl>}</Show><Capabilities rows={a.request.capabilities} />
    </details>
    <details><summary>{m.decision}</summary>
      <Show when={a.decision} fallback={<p>{m.unavailable}</p>}>{d => <dl>
        <dt>{m.decisionResult}</dt><dd>{d().status === "failed" ? m.failedDecision : outcomes[d().outcome!]}</dd>
        <dt>{m.reason}</dt><dd>{d().reason}</dd><dt>{m.evaluationTime}</dt><dd>{time(d().evaluatedAt)}</dd><dt>{m.decisionId}</dt><dd>{d().id}</dd>
      </dl>}</Show>
      <p>{a.request.state === "rejected" ? requestStates.rejected : a.decision?.outcome === "deny" ? outcomes.deny : requestStates[a.request.state]}</p>
      <dl><dt>{m.approval}</dt><dd>{a.decision?.outcome === "permit" ? m.permitApproval : actor(a.approval)}</dd>
        <dt>{m.resolution}</dt><dd>{actor(a.resolution)}</dd>
        <dt>{m.approvalRevoked}</dt><dd>{a.approval?.revokedAt == null ? m.none : time(a.approval.revokedAt)}</dd></dl>
      <p>{m.authority}</p>
      <Show when={a.grant} fallback={<p>{m.noGrant}</p>}>{g => <dl><dt>{m.grant}</dt><dd>{g().id}</dd>
        <dt>{m.grantExpiry}</dt><dd>{time(g().expiresAt)}</dd>
        <dt>{m.maxIssuances}</dt><dd>{g().maxIssuances}</dd><dt>{m.grantRevoked}</dt><dd>{g().revokedAt === null ? m.none : time(g().revokedAt)}</dd></dl>}</Show>
    </details>
    <details><summary>{m.policies}</summary><For each={a.policies} fallback={<p>{m.none}</p>}>{p => <details>
      <summary><bdi>{p.name}</bdi> · {p.rule}</summary><dl><dt>{m.policyId}</dt><dd>{p.id}</dd>
        <dt>{m.condition}</dt><dd>{p.condition.kind === "cli" ? m.cli : formatCliSession(p.condition.sessionId)}</dd>
        <dt>{m.creationTime}</dt><dd>{time(p.createdAt)}</dd><dt>{m.creationActor}</dt><dd>{actor(p.creation)}</dd>
        <dt>{m.expiry}</dt><dd>{p.expiresAt === null ? m.unlimited : time(p.expiresAt)}</dd>
        <dt>{m.maxGrantDuration}</dt><dd>{p.maxGrantDuration}</dd>
        <dt>{m.revoked}</dt><dd>{p.revokedAt === null ? m.none : time(p.revokedAt)}</dd>
        <dt>{m.revocationActor}</dt><dd>{actor(p.revocation)}</dd></dl>
      <h3>{m.supported}</h3><Capabilities rows={p.capabilities} />
      <details><summary>{m.permissionSet} <bdi>{p.permissionSet.name}</bdi></summary><p>{m.id} {p.permissionSet.id}</p><Capabilities rows={p.permissionSet.permissions} /></details>
    </details>}</For></details>
    <Issuances rows={a.issuances} selected={props.issuanceId} />
  </>;
}
function Issuances(props: { rows: Audit["issuances"]; selected: string | undefined }) {
  return <details><summary>{m.issuance}</summary><For each={props.rows} fallback={<p>{m.noIssuance}</p>}>{i => <details open={i.id === props.selected}>
      <summary>{m.issuanceId} {i.id} · {states[i.state]}</summary><dl>
        <dt>{m.claimed}</dt><dd>{time(i.claimedAt)}</dd><dt>{m.providerResult}</dt><dd>{time(i.providerResultAt)}</dd>
        <dt>{m.tokenExpiry}</dt><dd>{time(i.expiresAt)}</dd><dt>{m.delivery}</dt><dd>{time(i.deliveredAt)}</dd>
        <dt>{m.withheld}</dt><dd>{i.withheldReason ?? m.none} {i.withheldAt === null ? "" : time(i.withheldAt)}</dd>
        <dt>{m.revocation}</dt><dd>{revocations[i.revocationState]}</dd>
        <dt>{m.revocationSource}</dt><dd>{i.revocationActor === "recipient" ? m.recipient : i.revocationActor === "broker" ? m.broker : m.unavailable}</dd>
        <dt>{m.revocationTime}</dt><dd>{time(i.revocationUpdatedAt)}</dd></dl>
    </details>}</For><p>{m.limitation}</p></details>;
}

export function AuditHistory(props: { onLoggedOut(): void; transport?: typeof fetch }) {
  const [data, setData] = createSignal<ReturnType<typeof parseHistory>>();
  const [status, setStatus] = createSignal<"idle" | "loading" | "failed">("idle");
  let active = true;
  onCleanup(() => { active = false; });
  async function load(before?: string) {
    if (status() === "loading") return;
    setStatus("loading");
    try {
      const response = await (props.transport ?? fetch)(`/v1/console/audit${before === undefined ? "" : `?before=${encodeURIComponent(before)}`}`,
        { credentials: "same-origin", cache: "no-store", redirect: "error", headers: { Accept: "application/json" } });
      if (!response.ok) throw new ApiError(response.status);
      if (response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid history type");
      const value = parseHistory(await response.json());
      if (value.next !== null && value.next === before) throw Error("Non-advancing history cursor");
      if (active) { setData(value); setStatus("idle"); }
    } catch (error) {
      if (!active) return;
      setData(undefined); setStatus("failed");
      if (error instanceof ApiError && error.status === 401) props.onLoggedOut();
    }
  }
  return <details on:toggle={event => { if (event.currentTarget.open && !data() && status() === "idle") void load(); }}>
    <summary>{m.historyTitle}</summary>
    <Show when={status() === "loading"}><p role="status">{m.loading}</p></Show>
    <Show when={status() === "failed"}><p role="status">{m.failed}</p><button type="button" on:click={() => void load()}>{m.retry}</button></Show>
    <Show when={data()} keyed>{page => <><ul class="summary-list"><For each={page.rows} fallback={<li>{m.emptyHistory}</li>}>{row => <li>
      <p>{row.kind === "issuance" ? m.issuanceId : `${m.requestId}:`} {row.id}</p><p>{time(row.createdAt)} · {row.kind === "issuance" ? m.issuance : row.status === "failed" ? m.evaluationFailed : row.outcome === null ? m.unavailable : outcomes[row.outcome]} · {formatIssuanceCount(new Intl.NumberFormat("ja-JP").format(row.issuanceCount))}</p>
      <AuditTrail id={row.id} kind={row.kind} onLoggedOut={props.onLoggedOut} {...(props.transport ? { transport: props.transport } : {})} />
    </li>}</For></ul><Show when={page.next}>{next => <button type="button" disabled={status() === "loading"} on:click={() => void load(next())}>{m.next}</button>}</Show></>}</Show>
  </details>;
}

/** Native disclosure keeps this secondary read independent from inventory and approval actions. */
export function AuditTrail(props: { id: string; kind: "request" | "issuance"; onLoggedOut(): void; transport?: typeof fetch }) {
  const [data, setData] = createSignal<ReturnType<typeof parseTrail>>();
  const [status, setStatus] = createSignal<"idle" | "loading" | "failed">("idle");
  let active = true;
  onCleanup(() => { active = false; });
  async function load() {
    if (status() === "loading") return;
    setStatus("loading");
    try {
      const response = await (props.transport ?? fetch)(`/v1/console/${props.kind === "request" ? "requests" : "tokens"}/${encodeURIComponent(props.id)}/audit`,
        { credentials: "same-origin", cache: "no-store", redirect: "error", headers: { Accept: "application/json" } });
      if (!response.ok) throw new ApiError(response.status);
      if (response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid audit type");
      const value = parseTrail(await response.json(), props.id, props.kind);
      if (active) { setData(value); setStatus("idle"); }
    } catch (error) {
      if (!active) return;
      setData(undefined); setStatus("failed");
      if (error instanceof ApiError && error.status === 401) props.onLoggedOut();
    }
  }
  return <details on:toggle={event => { if (event.currentTarget.open && !data() && status() === "idle") void load(); }}>
    <summary>{m.title}</summary>
    <Show when={status() === "loading"}><p role="status">{m.loading}</p></Show>
    <Show when={status() === "failed"}><p role="status">{m.failed}</p><button type="button" on:click={() => void load()}>{m.retry}</button></Show>
    <Show when={data()}>{value => <AuditEvidence data={value()} {...(props.kind === "issuance" ? { issuanceId: props.id } : {})} />}</Show>
  </details>;
}
