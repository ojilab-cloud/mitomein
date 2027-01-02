import { createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { AuditHistory, AuditTrail, Grounds } from "./audit/view.js";
import { ApiError } from "./requests/api.js";
import { parseOverview, parseTokens } from "./requests/model.js";
import { RequestSummary } from "./requests/RequestSummary.js";
import { paths } from "./routes.js";

export function createActivityApi(transport: typeof fetch = fetch) {
  async function read(path: string, method = "GET") {
    const response = await transport(`/v1/console/${path}`, { method, credentials: "same-origin", cache: "no-store",
      redirect: "error", headers: { Accept: "application/json" } });
    if (!response.ok) throw new ApiError(response.status);
    if (method === "GET" && response.headers.get("content-type")?.split(";")[0]?.trim() !== "application/json") throw Error("Invalid response type");
    return response;
  }
  return {
    async probe() { await read("delegation", "HEAD"); },
    async home() { return parseOverview(await (await read("overview")).json()); },
    async tokens() { return parseTokens(await (await read("tokens")).json()); },
  };
}
export type ActivityApi = ReturnType<typeof createActivityApi>;
const date = new Intl.DateTimeFormat("ja-JP", { dateStyle: "short", timeStyle: "medium" });
const number = new Intl.NumberFormat("ja-JP");
const time = (seconds: number) => date.format(seconds * 1000);
const labels = { home: "概要", tokens: "トークン", active: "有効", uncertain: "要確認" };

function Overview(props: { data: ReturnType<typeof parseOverview> }) {
  const { requests, tokens } = props.data;
  return <div class="overview">
    <section>
      <h2>承認申請</h2>
      <ul class="summary-list"><For each={requests} fallback={<li>承認待ちはありません</li>}>{row => <RequestSummary {...row} />}</For></ul>
      <a href={paths.pending}>承認待ち一覧</a>
    </section>
    <section>
      <h2>{labels.tokens}</h2>
      <p class="metric">{labels.active} <b>{number.format(tokens.count)}</b> 件</p>
      <Show when={tokens.uncertain > 0}><p class="status-chip" data-status="uncertain">{labels.uncertain} {number.format(tokens.uncertain)} 件</p></Show>
      <Show when={tokens.nextExpiry}>{expiry => <p class="summary-meta">次の期限 {time(expiry())}</p>}</Show>
      <a href={paths.tokens}>トークン一覧</a>
    </section>
  </div>;
}
function TokenList(props: { data: ReturnType<typeof parseTokens>; onLoggedOut(): void }) {
  return <><ul class="summary-list"><For each={props.data.tokens} fallback={<li>該当するトークンはありません</li>}>{token =>
    <li><details>
      <summary><span class="summary-title"><bdi>{"grounds" in token ? token.id : token.intent}</bdi></span>{" "}
        <span class="status-chip" data-status={token.status}>{token.status === "active" ? labels.active : labels.uncertain}</span>{" "}
        <span class="summary-meta">{token.expiresAt === null ? "期限不明" : `${time(token.expiresAt)} まで`}</span>
      </summary>
      {"grounds" in token ? <Grounds rows={token.grounds} /> : <dl>
        <dt>GitHub リポジトリ ID</dt><dd>{token.repositoryIds.join(", ")}</dd>
        <dt>権限</dt><dd>{Object.entries(token.permissions).map(([name, level]) => `${name}:${level}`).join(", ")}</dd>
        <dt>申請 ID</dt><dd>{token.requestId}</dd>
      </dl>}
      <dl>
        <dt>{token.status === "active" ? "発行日時" : "発行処理日時"}</dt><dd>{time(token.issuedAt)}</dd>
        <dt>発行 ID</dt><dd>{token.id}</dd>
      </dl>
      <AuditTrail id={token.id} kind="issuance" onLoggedOut={props.onLoggedOut} />
    </details></li>
  }</For></ul><AuditHistory onLoggedOut={props.onLoggedOut} /></>;
}

export function Activity(props: { page: "home" | "tokens"; api: ActivityApi; onLoggedOut: () => void }): JSX.Element {
  const [data, setData] = createSignal<ReturnType<typeof parseOverview | typeof parseTokens> | null>();
  const [loading, setLoading] = createSignal(false);
  let active = true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  async function load(): Promise<void> {
    if (!active || loading()) return;
    clearTimeout(timer);
    setLoading(true);
    try {
      const data = await props.api[props.page]();
      if (!active) return;
      const deadline = "requests" in data
        ? Math.min(data.tokens.nextExpiry ?? Infinity, ...data.requests.map(row => row.approvalExpiresAt))
        : data.tokens.reduce((min, token) => Math.min(min, token.expiresAt ?? Infinity), Infinity);
      if (Number.isFinite(deadline)) timer = setTimeout(() => void load(), Math.min(2147483647, (deadline - data.now) * 1000));
      setData(data);
    } catch (error) {
      if (!active) return;
      if (error instanceof ApiError && error.status === 401) props.onLoggedOut();
      else setData(null);
    } finally { if (active) setLoading(false); }
  }
  onMount(() => { void load(); });
  onCleanup(() => { active = false; clearTimeout(timer); });
  return <>
    <div class="toolbar"><h1>{labels[props.page]}</h1>
      <button type="button" class="secondary" disabled={loading()} on:click={() => void load()}>再取得</button>
    </div>
    <div aria-busy={loading()}>
      <Show when={data() === null}><p role="status">取得できませんでした</p></Show>
      <Show when={data()} keyed>{value => "requests" in value ? <Overview data={value} /> : <TokenList data={value} onLoggedOut={props.onLoggedOut} />}</Show>
    </div>
  </>;
}
