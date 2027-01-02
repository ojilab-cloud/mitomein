import { createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { Drawer } from "../components/drawer/index.js";
import { ApiError, type ConsoleApi, type Refusal } from "./api.js";
import { normalizeConfirmationCode, type Act, type Application, type ApplicationPage, type CliLoginDecision, type CliLoginDetail, type Condition, type Permission } from "./model.js";
import { formatAct, messages as m, refusals, rules, states, time } from "./messages.js";
import { RequestSummary } from "./RequestSummary.js";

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
    setView({ kind: "failed", notice: m.failed });
    onLoggedOut();
    return true;
  };
  async function load(notice = ""): Promise<void> {
    const mine = ++generation;
    setView({ kind: "loading" });
    try { const value = await read(); if (active && mine === generation) setView({ kind: "ready", value, notice }); }
    catch (error) { if (active && mine === generation && !loggedOut(error)) setView({ kind: "failed", notice: notice || m.failed }); }
  }
  async function send(shown: T, operation: () => Promise<Refusal | null>): Promise<void> {
    const current = view();
    if (!active || busy() || current.kind !== "ready" || current.value !== shown) return;
    setBusy(true);
    try {
      const refusal = await operation();
      if (active) await load(refusal ? refusals[refusal] : m.saved);
    } catch (error) {
      if (!active || loggedOut(error)) return;
      setView({ kind: "failed", notice: m.uncertain });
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
  return <dl><For each={props.rows}>{([name, value]) => <><dt>{name}</dt><dd><bdi>{value}</bdi></dd></>}</For></dl>;
}
function Section(props: { title: string; rows: readonly (readonly [string, string])[] }): JSX.Element {
  return <section><h2>{props.title}</h2><Rows rows={props.rows} /></section>;
}
// Each opaque string keeps an element of its own, so that none can pass for another.
const permissionRows = (p: Permission) => [[m.rprv, p.rprv], [m.resource, p.resource], [m.operation, p.operation]] as const;
const conditionRows = (conditions: readonly Condition[]) => conditions.length
  ? conditions.flatMap(c => [[m.conditionType, c.type], [m.conditionValue, c.value]] as const) : [[m.applied, m.none]] as const;
const actRow = (name: string, act: Act | null) => act ? [[name, formatAct(act.sessionId, act.at)] as const] : [];

function Withdrawal(props: { title: string; effect: string; busy: boolean; onClose: () => void; onCommit: () => void; children: JSX.Element }): JSX.Element {
  return <Drawer title={props.title} busy={props.busy} onClose={() => { if (!props.busy) props.onClose(); }}>
    {props.children}<Rows rows={[[m.effect, props.effect], [m.exposure, m.exposureDetail]]} />
    <div class="actions"><button type="button" disabled={props.busy} on:click={() => props.onCommit()}>{m.commit}</button>
      <button type="button" disabled={props.busy} on:click={() => props.onClose()}>{m.cancel}</button></div>
  </Drawer>;
}

export function RequestList(props: { api: ConsoleApi; state: "pending" | "resolved"; onLoggedOut: () => void }): JSX.Element {
  let before: string | undefined;
  const reading = createReading<ApplicationPage>(() => props.state === "pending" ? props.api.pending() : props.api.history(before), () => props.onLoggedOut());
  return <Reading title={m[props.state]} reading={reading}>{({ applications, next }) => <>
    <ul class="summary-list"><For each={applications} fallback={<li>{m.noApplications}</li>}>{item => <RequestSummary id={item.id} intent={item.declared.intent} state={item.state} createdAt={item.receivedAt} />}</For></ul>
    <Show when={next}>{cursor => <button type="button" on:click={() => { before = cursor(); void reading.load(); }}>{m.next}</button>}</Show>
  </>}</Reading>;
}

export function RequestPage(props: { api: ConsoleApi; id: string; onState: (state: "pending" | "resolved") => void; onLoggedOut: () => void }): JSX.Element {
  const reading = createReading<Application>(() => props.api.review(props.id), () => props.onLoggedOut());
  return <Reading title={m.review} reading={reading}>{shown => {
    props.onState(shown.state === "pending" ? "pending" : "resolved");
    const [withdrawing, setWithdrawing] = createSignal(false);
    const { verified: v, declared: d, decision } = shown;
    const github = shown.requests.some(({ permission }) => permission.rprv === "github");
    const decide = (action: "approve" | "reject") => void reading.send(shown, () => props.api.decide(shown.id, action, shown.reviewHash));
    return <article><p class="status-chip" data-status={shown.state}>{states[shown.state]}</p>
      <Section title={m.verified} rows={[[m.principal, v.principal], [m.delegator, v.delegator], [m.method, v.method], [m.bindingId, v.bindingId], [m.keyThumbprint, v.keyThumbprint]]} />
      <section><h2>{m.requested}</h2><Rows rows={[[m.audience, shown.audience]]} /><ul><For each={shown.requests}>{({ permission, conditions, policy }) => <li><Rows rows={[
        ...permissionRows(permission), ...conditionRows(conditions),
        ...(policy ? [[m.basis, rules[policy.rule]], [m.policyId, policy.id], [m.validUntil, time(policy.validUntil)], ...actRow(m.withdrawnAt, policy.withdrawn)] as const : [[m.basis, m.noBasis]] as const),
      ]} /></li>}</For></ul></section>
      <Section title={m.limits} rows={[[m.scope, m.thisApplicationOnly], [m.receivedAt, time(shown.receivedAt)], [m.expiresAt, time(shown.expiresAt)], ...(github ? [[m.githubToken, m.githubRisk] as const] : []), [m.exposure, m.exposureDetail]]} />
      <Section title={m.declared} rows={[[m.intent, d.intent ?? m.noIntent], [m.applicationId, d.applicationId]]} />
      <Show when={decision}>{made => <Section title={m.trail} rows={[[m.decidedAt, `${states[made().outcome]} / ${formatAct(made().sessionId, made().at)}`], ...actRow(m.withdrawnAt, made().withdrawn)]} />}</Show>
      <details><summary>{m.identifiers}</summary><Rows rows={[[m.id, shown.id], [m.reviewHash, shown.reviewHash]]} /></details>
      <Show when={shown.state === "pending"}><div class="actions">
        <button type="button" disabled={reading.busy()} on:click={() => decide("approve")}>{m.approve}</button>
        <button type="button" class="secondary" disabled={reading.busy()} on:click={() => decide("reject")}>{m.reject}</button></div></Show>
      <Show when={shown.state === "approved"}><button type="button" class="secondary" on:click={() => setWithdrawing(true)}>{m.withdrawApproval}</button></Show>
      <Show when={withdrawing()}><Withdrawal title={m.withdrawApproval} effect={m.approvalEffect} busy={reading.busy()} onClose={() => setWithdrawing(false)}
        onCommit={() => void reading.send(shown, () => props.api.withdrawApproval(shown.id))}><Rows rows={[[m.id, shown.id], [m.principal, v.principal], [m.audience, shown.audience]]} />
        <ul><For each={shown.requests}>{({ permission }) => <li><Rows rows={permissionRows(permission)} /></li>}</For></ul></Withdrawal></Show>
    </article>;
  }}</Reading>;
}

type LoginView<T> = { kind: "loading"; message: string } | { kind: "ready"; value: T; token: number; notice?: string }
  | { kind: "failure" } | { kind: "forbidden" } | { kind: "outcome"; message: string; notice?: string };

function lifetime() {
  let generation = 0;
  let active = true;
  onCleanup(() => { active = false; generation++; });
  return { next: () => ++generation, current: (token: number) => active && token === generation };
}
function Status(props: { children: JSX.Element }): JSX.Element {
  return <p role="status">{props.children}</p>;
}
function Failure(): JSX.Element {
  return <><Status>最新の状態を確認できません。</Status><a href="/requests">最新の一覧を取得</a></>;
}

function CliEvidence(props: { detail: CliLoginDetail }): JSX.Element {
  const detail = props.detail;
  return <><h1>CLI ログインの確認</h1><Section title="開始元の情報" rows={[
    ["端末名（自己申告・未検証）", detail.label], ["開始元 IP", detail.initiatorIp ?? "情報なし"], ["開始元の国", detail.initiatorCountry ?? "情報なし"],
    ["開始時刻", time(detail.createdAt)], ["ログイン手続きの期限", time(detail.expiresAt)],
    ...((detail.maxSessionHours ?? 0) > 0 ? [] : [["Workload Session の有効期間", `${detail.sessionLifetimeSeconds} 秒`]] as [string, string][]),
  ]} /></>;
}

export function CliLoginPage(props: { api: ConsoleApi; id: string; requestedHours?: number | undefined; onLoggedOut: () => void; onDone: () => void }): JSX.Element {
  const alive = lifetime();
  const [view, setView] = createSignal<LoginView<CliLoginDetail>>({ kind: "loading", message: "CLI ログインを再取得中…" });
  function failure(error: unknown, token: number): void {
    if (!alive.current(token)) return;
    setView({ kind: error instanceof ApiError && error.status === 403 ? "forbidden" : "failure" });
    if (error instanceof ApiError && error.status === 401) props.onLoggedOut();
  }
  async function load(notice?: string): Promise<void> {
    const token = alive.next();
    setView({ kind: "loading", message: "CLI ログインを再取得中…" });
    try {
      const detail = await props.api.cliLogin(props.id);
      if (!alive.current(token)) return;
      setView({ kind: "ready", value: detail, token, ...(notice === undefined ? {} : { notice }) });
      if (detail.expiresAt <= Math.floor(Date.now() / 1000)) props.onDone();
    } catch (error) {
      if (!alive.current(token)) return;
      if (error instanceof ApiError && error.status === 404) {
        setView({ kind: "outcome", message: "このログイン手続きは利用できません。", ...(notice === undefined ? {} : { notice }) });
        props.onDone();
      } else failure(error, token);
    }
  }
  async function send(decision: CliLoginDecision, token: number): Promise<void> {
    if (!alive.current(token)) return;
    const sending = alive.next();
    setView({ kind: "loading", message: "判断を送信中…" });
    try {
      const result = await props.api.decideCliLogin(props.id, decision);
      if (!alive.current(sending)) return;
      if (result === "approved" || result === "denied") {
        setView({ kind: "outcome", message: result === "approved" ? "CLI ログインを承認しました。" : "CLI ログインを拒否しました。" });
        props.onDone();
      } else await load(result === "incorrect" ? "確認コードが一致しません。" : "別の判断が先に確定しました。");
    } catch (error) { failure(error, sending); }
  }
  void load();
  return <Show when={view()} keyed>{current => {
    if (current.kind === "loading") return <Status>{current.message}</Status>;
    if (current.kind === "outcome") return <><Status>{current.message}</Status><Show when={current.notice}><p>{current.notice}</p></Show></>;
    if (current.kind === "forbidden") {
      const token = alive.next();
      return <><Status>CLI ログインを確認できません。このインスタンスに登録した本人でログインしているか確認してください。</Status><button type="button" on:click={() => { if (alive.current(token)) void load(); }}>CLI ログインを再取得</button></>;
    }
    if (current.kind !== "ready") return <Failure />;
    const [validation, setValidation] = createSignal("");
    let code!: HTMLInputElement;
    let duration: HTMLSelectElement | undefined;
    const hoursFormat = new Intl.NumberFormat("ja", { style: "unit", unit: "hour", unitDisplay: "long" });
    const ceiling = current.value.maxSessionHours ?? 0;
    const initialHours = Math.min(props.requestedHours ?? 6, ceiling);
    const [selectedHours, setSelectedHours] = createSignal(initialHours);
    const submit = (decision: "approve" | "deny"): void => {
      if (!alive.current(current.token)) return;
      let payload: CliLoginDecision = { decision: "deny" };
      if (decision === "approve") {
        const normalized = normalizeConfirmationCode(code.value);
        if (normalized === null) { setValidation("確認コードが不正です（8 文字）。"); return; }
        const sessionHours = duration === undefined ? undefined : Number(duration.value);
        if (sessionHours !== undefined && (!Number.isInteger(sessionHours) || sessionHours < 1
          || sessionHours > (current.value.maxSessionHours ?? 0))) {
          setValidation("ログインの有効期間を選択してください。"); return;
        }
        payload = { decision: "approve", confirmationCode: normalized,
          ...(sessionHours === undefined ? {} : { sessionHours }) };
      }
      code.value = "";
      void send(payload, current.token);
    };
    return <><Show when={current.notice}><Status>{current.notice}</Status></Show><article><CliEvidence detail={current.value} />
      <Show when={current.value.expiresAt > Math.floor(Date.now() / 1000)} fallback={<p>ログイン手続きの期限切れ</p>}>
        <Show when={props.requestedHours !== undefined}>
          <p>CLI の希望：{hoursFormat.format(props.requestedHours!)}（初期選択のみ）。{ceiling === 0 ? "この配備先では時間指定を利用できません。" : props.requestedHours! > ceiling ? `運用上限の ${hoursFormat.format(ceiling)}までに制限しています。` : ""}</p>
        </Show>
        <Show when={ceiling > 0}>
          <label>ログインの有効期間<select ref={duration} on:change={event => setSelectedHours(Number(event.currentTarget.value))}>
            {Array.from({ length: 24 }, (_, i) => i + 1).map(hours =>
              <option value={hours} selected={hours === initialHours} disabled={hours > ceiling}>{hoursFormat.format(hours)}</option>)}
          </select></label>
          <Show when={props.requestedHours !== undefined}><p>承認する有効期間：{hoursFormat.format(selectedHours())}</p></Show>
        </Show>
        <label>CLI 確認コード<input ref={code} type="text" autocomplete="off" autocapitalize="characters" spellcheck={false} /></label>
        <Status>{validation()}</Status><div class="actions"><button type="button" on:click={() => submit("approve")}>CLI ログインを承認</button><button type="button" class="secondary" on:click={() => submit("deny")}>CLI ログインを拒否</button></div>
      </Show>
    </article></>;
  }}</Show>;
}
