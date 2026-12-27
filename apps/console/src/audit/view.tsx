import { createSignal, For, onCleanup, Show } from "solid-js";
import { ApiError } from "../requests/api.js";
import { parseHistory, validateAudit, type Audit } from "./model.js";
import { messages as m, outcomes, requestStates, revocations, states } from "./messages.js";

const date = new Intl.DateTimeFormat("ja-JP", { dateStyle: "short", timeStyle: "medium", timeZone: "UTC" });
const time = (value: number | null) => value === null ? m.unavailable : `${date.format(value * 1000)} UTC`;
const actor = (value: { humanId: string; sessionId: string; at: number } | null) => value === null ? m.unavailable
  : `${value.humanId} / Console session: ${value.sessionId} / ${time(value.at)}`;
function Capabilities(props: { rows: readonly { resource: string; operation: string }[] }) {
  return <ul><For each={props.rows}>{row => <li><code>{row.resource}</code> · <code>{row.operation}</code></li>}</For></ul>;
}
export function AuditEvidence(props: { data: Audit; issuanceId?: string }) {
  const a = props.data;
  return <>
    <p>{m.history}</p>
    <details><summary>{m.original}</summary>
      <dl><dt>申請 ID</dt><dd>{a.request.id}</dd><dt>内容のハッシュ</dt><dd>{a.request.contentHash}</dd>
        <dt>申請時刻</dt><dd>{time(a.request.createdAt)}</dd><dt>Workload</dt><dd>{a.request.workload}</dd>
        <dt>Delegator</dt><dd>{a.request.delegator}</dd><dt>受領者</dt><dd>{a.request.recipient}</dd></dl>
      <h3>{m.self}</h3><p><bdi>{a.request.intent}</bdi></p><p><bdi>{a.request.environment}</bdi></p>
      <h3>{m.verified}</h3><Show when={a.request.github} fallback={<p>{m.unavailable}</p>}>{scope => <dl>
        <dt>Installation / Organization IDs</dt><dd>{scope().installationId} / {scope().organizationId}</dd>
        <dt>Repository IDs</dt><dd>{scope().repositoryIds.join(", ")}</dd>
        <dt>Provider permissions</dt><dd>{Object.entries(scope().permissions).map(([k, v]) => `${k}:${v}`).join(", ")}</dd>
      </dl>}</Show><Capabilities rows={a.request.capabilities} />
    </details>
    <details><summary>{m.decision}</summary>
      <Show when={a.decision} fallback={<p>{m.unavailable}</p>}>{d => <dl>
        <dt>Decision</dt><dd>{d().status === "failed" ? "評価失敗（Deny ではありません）" : outcomes[d().outcome!]}</dd>
        <dt>理由</dt><dd>{d().reason}</dd><dt>評価時刻</dt><dd>{time(d().evaluatedAt)}</dd><dt>Decision ID</dt><dd>{d().id}</dd>
      </dl>}</Show>
      <p>{a.request.state === "rejected" ? requestStates.rejected : a.decision?.outcome === "deny" ? outcomes.deny : requestStates[a.request.state]}</p>
      <dl><dt>{m.approval}</dt><dd>{a.decision?.outcome === "permit" ? m.permitApproval : actor(a.approval)}</dd>
        <dt>{m.resolution}</dt><dd>{actor(a.resolution)}</dd>
        <dt>個別承認の取り消し時刻</dt><dd>{a.approval?.revokedAt == null ? m.none : time(a.approval.revokedAt)}</dd></dl>
      <p>{m.authority}</p>
      <Show when={a.grant} fallback={<p>{m.noGrant}</p>}>{g => <dl><dt>{m.grant}</dt><dd>{g().id}</dd>
        <dt>Grant 期限（トークン自体の期限ではありません）</dt><dd>{time(g().expiresAt)}</dd>
        <dt>発行回数の上限</dt><dd>{g().maxIssuances}</dd><dt>Grant の取り消し</dt><dd>{g().revokedAt === null ? m.none : time(g().revokedAt)}</dd></dl>}</Show>
    </details>
    <details><summary>{m.policies}</summary><For each={a.policies} fallback={<p>{m.none}</p>}>{p => <details>
      <summary><bdi>{p.name}</bdi> · {p.rule}</summary><dl><dt>Policy ID</dt><dd>{p.id}</dd>
        <dt>条件</dt><dd>{p.condition.kind === "cli" ? "CLI" : `CLI Session: ${p.condition.sessionId}`}</dd>
        <dt>作成時刻</dt><dd>{time(p.createdAt)}</dd><dt>{m.creationActor}</dt><dd>{actor(p.creation)}</dd>
        <dt>期限</dt><dd>{p.expiresAt === null ? "期限なし" : time(p.expiresAt)}</dd>
        <dt>Grant 期間の上限（秒）</dt><dd>{p.maxGrantDuration}</dd>
        <dt>{m.revoked}</dt><dd>{p.revokedAt === null ? m.none : time(p.revokedAt)}</dd>
        <dt>取り消した本人の操作</dt><dd>{actor(p.revocation)}</dd></dl>
      <h3>この Policy が支えた具体的な権限</h3><Capabilities rows={p.capabilities} />
      <details><summary>Permission Set: <bdi>{p.permissionSet.name}</bdi></summary><p>ID: {p.permissionSet.id}</p><Capabilities rows={p.permissionSet.permissions} /></details>
    </details>}</For></details>
    <details><summary>{m.issuance}</summary><For each={a.issuances} fallback={<p>{m.noIssuance}</p>}>{i => <details open={i.id === props.issuanceId}>
      <summary>発行 ID: {i.id} · {states[i.state]}</summary><dl>
        <dt>発行処理開始</dt><dd>{time(i.claimedAt)}</dd><dt>Provider 結果の記録</dt><dd>{time(i.providerResultAt)}</dd>
        <dt>トークン自体の期限</dt><dd>{time(i.expiresAt)}</dd><dt>配信の記録</dt><dd>{time(i.deliveredAt)}</dd>
        <dt>引き渡し保留</dt><dd>{i.withheldReason ?? m.none} {i.withheldAt === null ? "" : time(i.withheldAt)}</dd>
        <dt>失効結果</dt><dd>{revocations[i.revocationState]}</dd>
        <dt>失効結果の確認主体</dt><dd>{i.revocationActor === "recipient" ? m.recipient : i.revocationActor === "broker" ? m.broker : m.unavailable}</dd>
        <dt>失効結果の記録時刻</dt><dd>{time(i.revocationUpdatedAt)}</dd></dl>
    </details>}</For><p>{m.limitation}</p></details>
  </>;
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
    <summary>過去の発行・判断の履歴</summary>
    <Show when={status() === "loading"}><p role="status">{m.loading}</p></Show>
    <Show when={status() === "failed"}><p role="status">{m.failed}</p><button type="button" on:click={() => void load()}>{m.retry}</button></Show>
    <Show when={data()} keyed>{page => <><ul class="summary-list"><For each={page.rows} fallback={<li>履歴はありません。</li>}>{row => <li>
      <p>申請 ID: {row.id}</p><p>{time(row.createdAt)} · {row.status === "failed" ? "評価失敗" : row.outcome === null ? m.unavailable : outcomes[row.outcome]} · 発行処理 {row.issuanceCount} 件</p>
      <AuditTrail id={row.id} kind="request" onLoggedOut={props.onLoggedOut} {...(props.transport ? { transport: props.transport } : {})} />
    </li>}</For></ul><Show when={page.next}>{next => <button type="button" disabled={status() === "loading"} on:click={() => void load(next())}>次のページ</button>}</Show></>}</Show>
  </details>;
}

/** Native disclosure keeps this secondary read independent from inventory and approval actions. */
export function AuditTrail(props: { id: string; kind: "request" | "issuance"; onLoggedOut(): void; transport?: typeof fetch }) {
  const [data, setData] = createSignal<Audit>();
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
      const value = validateAudit(await response.json(), props.id, props.kind);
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
