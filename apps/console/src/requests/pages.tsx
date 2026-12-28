import { createSignal, For, onCleanup, Show, type JSX } from "solid-js";
import { AuditTrail } from "../audit/view.js";
import { ApiError, type ConsoleApi } from "./api.js";
import { RequestSummary } from "./RequestSummary.js";
import { normalizeConfirmationCode, stateLabels, type CliLoginDecision, type CliLoginDetail, type RequestDetail, type RequestPage as RequestListPage } from "./model.js";

type ListState = "pending" | "resolved";
type View<T> = { kind: "loading"; message: string } | { kind: "ready"; value: T; token: number; notice?: string }
  | { kind: "failure" } | { kind: "forbidden" } | { kind: "outcome"; message: string; notice?: string };

function lifetime() {
  let generation = 0;
  let active = true;
  onCleanup(() => { active = false; generation++; });
  return { next: () => ++generation, current: (token: number) => active && token === generation };
}
function time(seconds: number): string {
  return new Date(seconds * 1000).toLocaleString("ja-JP", { timeZone: "UTC" }) + " UTC";
}
function Section(props: { title: string; rows: [string, string][] }): JSX.Element {
  return <section><h2>{props.title}</h2><dl><For each={props.rows}>{row => <><dt>{row[0]}</dt><dd>{row[1]}</dd></>}</For></dl></section>;
}
function Status(props: { children: JSX.Element }): JSX.Element {
  return <p role="status">{props.children}</p>;
}
function Failure(): JSX.Element {
  return <><Status>最新の状態を確認できません。</Status><a href="/requests">最新の一覧を取得</a></>;
}

export function RequestList(props: { api: ConsoleApi; state: ListState; onLoggedOut: () => void }): JSX.Element {
  const alive = lifetime();
  const [view, setView] = createSignal<View<RequestListPage>>({ kind: "loading", message: "一覧を取得中…" });
  async function load(cursor?: string): Promise<void> {
    const token = alive.next();
    setView({ kind: "loading", message: "一覧を取得中…" });
    try {
      const value = await (cursor === undefined ? props.api.list(props.state) : props.api.list(props.state, cursor));
      if (alive.current(token)) setView({ kind: "ready", value, token });
    } catch (error) {
      if (!alive.current(token)) return;
      setView({ kind: "failure" });
      if (error instanceof ApiError && error.status === 401) props.onLoggedOut();
    }
  }
  void load();
  return <Show when={view()} keyed>{current => {
    if (current.kind === "loading") return <Status>{current.message}</Status>;
    if (current.kind !== "ready") {
      const token = alive.next();
      return <><Status>最新の状態を確認できません。</Status><button type="button" on:click={() => { if (alive.current(token)) void load(); }}>最新の一覧を取得</button></>;
    }
    return <><h1>{props.state === "pending" ? "承認待ちの申請" : "判断の履歴"}</h1>
      <ul class="summary-list"><For each={current.value.requests}>{request => <RequestSummary id={request.content.requestId} intent={request.content.intent} state={request.state} />}</For></ul>
      <Show when={current.value.nextCursor}>{cursor => <button type="button" on:click={() => { if (alive.current(current.token)) void load(cursor()); }}>次のページ</button>}</Show>
      <Show when={current.value.requests.length === 0}><p>該当する申請はありません。</p></Show>
    </>;
  }}</Show>;
}

function RequestEvidence(props: { detail: RequestDetail }): JSX.Element {
  const detail = props.detail;
  const c = detail.content;
  return <><div class="toolbar"><h1>申請の確認</h1><p class="status-chip" data-status={detail.state}>{stateLabels[detail.state]}</p></div>
    <Section title="Workload の自己申告（未検証）" rows={[["作業の目的", c.intent], ["実行環境", c.environment]]} />
    <Section title="Broker が確認した対象・実効権限" rows={[
      ["GitHub Installation ID", String(c.github.installationId)], ["Organization ID", String(c.github.organizationId)], ["Repository IDs", c.github.repositoryIds.join(", ")],
      ...Object.entries(c.github.permissions).map(([name, level]): [string, string] => [name, level]),
    ]} />
    <Show when={detail.impacts.length > 0}><Section title="操作の影響" rows={detail.impacts.map(impact => ["影響", impact])} /></Show>
    <Section title="Broker が確認した主体" rows={[
      ["申請者・委譲先（Workload）", c.workload], ["委譲者（Delegator）", c.delegator], ["認証情報の受領者", c.recipient],
    ]} />
    <Section title="期限と発行条件" rows={[
      ["承認期限", time(c.approvalExpiresAt)], ["認証情報を取得できる期間の上限（Grant 期限）", time(c.grantExpiresAt)],
      ["取得後のトークン自体の最長有効期間", `${c.providerMaxDurationSeconds} 秒（Provider の上限）`], ["発行回数の上限", String(c.maxIssuances)],
      ["失効の限界", "発行済みトークンの早期失効保証なし・利用先の鍵やアクセス権は残存し得る"],
    ]} />
    <Show when={detail.resolvedAt !== null}><p>判断・終了日時: {time(detail.resolvedAt!)}</p></Show>
    <details><summary>対象別の権限</summary><ul><For each={c.capabilities}>{item =>
      <li><code>{item.resource}</code> · <code>{item.operation}</code></li>
    }</For></ul></details>
    <details><summary>識別情報</summary><p>申請 ID: {c.requestId}</p><p>表示内容のハッシュ: {detail.contentHash}</p></details>
  </>;
}

export function RequestPage(props: { api: ConsoleApi; id: string; onLoggedOut: () => void; onState: (state: ListState) => void }): JSX.Element {
  const alive = lifetime();
  const [view, setView] = createSignal<View<RequestDetail>>({ kind: "loading", message: "申請を再取得中…" });
  function failure(error: unknown, token: number): void {
    if (!alive.current(token)) return;
    setView({ kind: "failure" });
    if (error instanceof ApiError && error.status === 401) props.onLoggedOut();
  }
  async function load(notice?: string): Promise<void> {
    const token = alive.next();
    setView({ kind: "loading", message: "申請を再取得中…" });
    try {
      const detail = await props.api.detail(props.id);
      if (!alive.current(token)) return;
      setView({ kind: "ready", value: detail, token, ...(notice === undefined ? {} : { notice }) });
      props.onState(detail.state === "pending" ? "pending" : "resolved");
    } catch (error) { failure(error, token); }
  }
  async function send(action: "approve" | "reject", current: Extract<View<RequestDetail>, { kind: "ready" }>): Promise<void> {
    if (!alive.current(current.token)) return;
    const token = alive.next();
    setView({ kind: "loading", message: "判断を送信中…" });
    try {
      const result = await props.api.decide(props.id, action, current.value.contentHash);
      if (alive.current(token)) await load(result === "stale" ? "申請の状態が変わりました。判断は未確定です。" : "状態を更新しました。");
    } catch (error) { failure(error, token); }
  }
  void load();
  return <Show when={view()} keyed>{current => {
    if (current.kind === "loading") return <Status>{current.message}</Status>;
    if (current.kind !== "ready") return <Failure />;
    const expired = current.value.content.approvalExpiresAt <= Math.floor(Date.now() / 1000);
    return <><Show when={current.notice}><Status>{current.notice}</Status></Show><article><RequestEvidence detail={current.value} />
      <Show when={current.value.state === "pending"}>
        <Show when={!expired} fallback={<p>承認期限切れ</p>}><div class="actions"><button type="button" on:click={() => void send("approve", current)}>この内容を承認</button><button type="button" class="secondary" on:click={() => void send("reject", current)}>拒否</button></div></Show>
      </Show>
      <AuditTrail id={props.id} kind="request" onLoggedOut={props.onLoggedOut} />
    </article></>;
  }}</Show>;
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
  const [view, setView] = createSignal<View<CliLoginDetail>>({ kind: "loading", message: "CLI ログインを再取得中…" });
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
    const initialHours = props.requestedHours === undefined ? 6 : Math.min(props.requestedHours, ceiling);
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
