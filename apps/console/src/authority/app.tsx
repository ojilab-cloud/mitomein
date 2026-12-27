import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show, type JSX } from "solid-js";
import { ApiError } from "../requests/api.js";
import type { GithubApi } from "../github/api.js";
import type { PresetApi } from "../presets/api.js";
import { applyPreset, detachChangedBindings, type BoundRules, type Catalog, type Change, type PresetBinding } from "../presets/model.js";
import { PresetManagement, PresetPicker, presetLabel } from "../presets/view.js";
import { createAuthorityId, type AuthorityApi } from "./api.js";
import { deadline, localDate, time } from "./forms.js";
import { createGithubAuthorityProvider } from "./github.js";
import { approved, capabilityKey, live, parsePolicy, policyStatus, ruleDiff, type AuthorityState, type Effect, type Mutation, type PolicyVersion, type Rule } from "./model.js";
import type { AuthorityProvider } from "./provider.js";

const scopeLabel = (resource: string): string => resource.startsWith("github:repositories:") ? `${resource}（組織の現在・将来の全リポジトリ）` : resource;
function Meta(props: { rows: [string, string][] }): JSX.Element { return <dl><For each={props.rows}>{([label, value]) => <><dt>{label}</dt><dd>{value}</dd></>}</For></dl>; }

export function PolicyPage(props: { api: AuthorityApi; githubApi: GithubApi; presetApi: PresetApi; onLoggedOut: () => void; onDenied: () => void }): JSX.Element {
  let active = true; let generation = 0;
  onCleanup(() => { active = false; generation++; });
  const provider = createGithubAuthorityProvider(props.githubApi);
  const [state, setState] = createSignal<AuthorityState>(); const [catalog, setCatalog] = createSignal<Catalog>();
  const [status, setStatus] = createSignal(""); const [busy, setBusy] = createSignal(false); const [pending, setPending] = createSignal<Mutation>();
  const [actionRevision, setActionRevision] = createSignal(0);
  const [providerFailure, setProviderFailure] = createSignal(false); const [editing, setEditing] = createSignal(false);
  const versions = createMemo(() => state()?.policies.filter(row => parsePolicy(row.content).delegator === state()!.humans[0].id).sort((a, b) => b.version - a.version) ?? []);
  const latest = createMemo(() => versions().find(row => live(row, state()!.now)));
  const basis = createMemo(() => state() === undefined ? undefined : latest()?.id ?? "new");
  let previousBasis: string | undefined;
  createEffect(() => { const next = basis(); if (previousBasis !== undefined && next !== undefined && next !== previousBasis && editing()) { setEditing(false); setStatus("競合"); } previousBasis = next; });
  const valid = () => active && !busy() && pending() === undefined && state() !== undefined;
  function denied(error: unknown, source: "policy" | "optional" = "policy"): boolean {
    if (!(error instanceof ApiError)) return false;
    if (error.status !== 401 && error.status !== 403 && !(source === "policy" && error.status === 404)) return false;
    generation++; setState(undefined); setCatalog(undefined); setPending(undefined); setEditing(false);
    if (error.status === 401) { setStatus("未ログイン"); props.onLoggedOut(); } else { setStatus(""); props.onDenied(); }
    return true;
  }
  async function refresh(token: number): Promise<boolean> {
    try { const next = await props.api.read(); if (!active || token !== generation) return false; setState(next); return true; }
    catch (error) { if (!active || token !== generation) return false; if (!denied(error)) { setState(undefined); setStatus("取得失敗"); } return false; }
  }
  async function start(): Promise<void> {
    if (!active || busy()) return;
    const token = ++generation; setBusy(true); setPending(undefined);
    try {
      if (!await refresh(token)) return;
      try {
        const next = await props.presetApi.read();
        if (!active || token !== generation) return;
        setCatalog(next);
      } catch (error) {
        if (!active || token !== generation || denied(error, "optional")) return;
        setCatalog(undefined);
      }
      try {
        await provider.load();
        if (!active || token !== generation) return;
        setProviderFailure(false);
      } catch (error) {
        if (!active || token !== generation || denied(error, "optional")) return;
        setProviderFailure(true);
      }
    } finally { if (active) setBusy(false); }
  }
  async function send(body: Mutation): Promise<void> {
    if (!active || busy() || state() === undefined) return;
    const token = generation; const snapshot = structuredClone(body); setPending(snapshot); setBusy(true); setActionRevision(value => value + 1);
    try {
      await props.api.mutate(snapshot); if (!active || token !== generation) return;
      setPending(undefined); if (body.kind === "policy_version_create") setEditing(false); setStatus("保存済み"); await refresh(token);
    } catch (error) {
      if (!active || token !== generation || denied(error)) return;
      if (error instanceof ApiError && error.status === 409) { setPending(undefined); if (body.kind === "policy_version_create") setEditing(false); setStatus("競合"); await refresh(token); }
      else if (error instanceof ApiError && error.status === 400) { setPending(undefined); setStatus("入力を確認してください"); }
      else setStatus("送信結果不明");
    } finally { if (active) setBusy(false); }
  }
  function base(targetId: string) { return { id: createAuthorityId(), targetHumanId: state()!.humans[0].id, targetId }; }
  function Action(action: { title: string; build: () => Mutation }): JSX.Element {
    let mounted = true; onCleanup(() => { mounted = false; }); const snapshot = state();
    return <Show when={actionRevision() + 1} keyed>{revision => <button type="button" on:click={event => { if (mounted && revision === actionRevision() + 1 && event.currentTarget.isConnected && snapshot === state() && valid()) void send(action.build()); }}>{action.title}</button>}</Show>;
  }
  async function savePreset(change: Change): Promise<void> {
    if (!valid()) return;
    const token = generation; setBusy(true);
    try {
      await props.presetApi.save(change); if (!active || token !== generation) return;
      const next = await props.presetApi.read(); if (!active || token !== generation) return;
      setCatalog(next); setStatus("Permission Set を保存しました。ポリシーは変更していません。");
    } catch (error) {
      if (!active || token !== generation || denied(error, "optional")) return;
      if (error instanceof ApiError && error.status === 409) throw new Error("競合: 再取得し、最新の版を確認してから保存してください。");
      if (error instanceof ApiError && error.status === 400) throw new Error("入力を確認してください。利用できない権限や古い提案は保存できません。");
      throw new Error("送信結果不明: 再取得して保存結果を確認してください。自動再送はしません。");
    } finally { if (active) setBusy(false); }
  }
  function Approval(view: { version: PolicyVersion; current: PolicyVersion | undefined }): JSX.Element {
    const after = () => parsePolicy(view.version.content); const before = () => view.current === undefined ? undefined : parsePolicy(view.current.content);
    const bindingDiff = () => {
      const old = before()?.presetBindings ?? []; const next = after().presetBindings ?? [];
      return [...old.filter(binding => !next.some(value => JSON.stringify(value) === JSON.stringify(binding))).map(binding => ({ label: "セット参照を削除", binding })), ...next.filter(binding => !old.some(value => JSON.stringify(value) === JSON.stringify(binding))).map(binding => ({ label: "セット参照を追加", binding }))];
    };
    const timeDiff = (): [string, string][] => {
      const old = before(); if (!old || !view.current) return []; const next = after(); const result: [string, string][] = [];
      if (old.validFrom !== next.validFrom) result.push(["適用開始の変更", `${time(old.validFrom)} → ${time(next.validFrom)}`]);
      if (view.current.expiresAt !== view.version.expiresAt) result.push(["期限の変更", `${time(view.current.expiresAt)} → ${time(view.version.expiresAt)}`]);
      if (old.maxGrantDuration !== next.maxGrantDuration) result.push(["最長 Grant 期間の変更", `${old.maxGrantDuration} → ${next.maxGrantDuration} 秒`]); return result;
    };
    return <section><h3>承認差分</h3><Meta rows={[["対象者", state()!.humans[0].subject], ["適用開始", time(after().validFrom)], ["期限", time(view.version.expiresAt)], ["最長 Grant 期間", `${after().maxGrantDuration} 秒`]]}/><Meta rows={timeDiff()}/>
      <p>{view.current === undefined ? "承認済み版なし" : `v${view.current.version}`} → v{view.version.version}</p>
      <For each={ruleDiff(before()?.rules ?? [], after().rules)} fallback={<p>能力・効果の変更なし</p>}>{change => <p>{scopeLabel(change.capability.resource)} · {change.capability.operation} · {change.before ?? "なし"} → {change.after ?? "なし"}</p>}</For>
      <For each={bindingDiff()}>{({ label, binding }) => <p>{label}: {presetLabel(binding)} · {scopeLabel(binding.resource)} · {binding.effect}（固定版）</p>}</For>
      <p>この版の対象・操作・効果・期間を承認します。Permit の申請は個別承認なしで進みます。組織全体の対象には今後作成・移管されるリポジトリも含みます。</p>
      <Action title={`ポリシー v${view.version.version} を承認`} build={() => ({ ...base(view.version.id), kind: "policy_approve", expiresAt: view.version.expiresAt, replacesId: view.current?.id ?? null })}/>
    </section>;
  }
  onMount(() => { void start(); });
  return <section class="authority-screen"><p role="status">{status()}</p>
    <Show when={state()} fallback={<button type="button" disabled={busy()} on:click={event => { if (event.currentTarget.isConnected) void start(); }}>再取得</button>}>
      <h1>ポリシー</h1><fieldset disabled={busy() || pending() !== undefined}>
        <button type="button" on:click={event => { if (event.currentTarget.isConnected && valid()) void start(); }}>再取得</button>
        <article><section>
          <p>{(() => { const row = versions().find(row => approved(state()!, row)); return row === undefined ? "なし" : `${policyStatus(state()!, row)} · v${row.version} · ${time(row.expiresAt)}`; })()}</p>
          <Show when={versions().some(row => approved(state()!, row) && parsePolicy(row.content).rules.length === 0)}><p>ルールが空のため、権限を委譲しません。新しい版にルールを追加し、保存後に承認してください。</p></Show>
          <Show when={versions().filter(row => policyStatus(state()!, row) === "未承認").length}><details><summary>未承認 {versions().filter(row => policyStatus(state()!, row) === "未承認").length}</summary><For each={versions().filter(row => policyStatus(state()!, row) === "未承認")}>{version => <Approval version={version} current={versions().find(row => row.policyId === version.policyId && approved(state()!, row))}/>}</For></details></Show>
          <details><summary>ポリシーの詳細</summary><For each={versions()}>{version => <details><summary>v{version.version} · {policyStatus(state()!, version)} · {time(version.expiresAt)}</summary>
            <Meta rows={[["対象者", state()!.humans[0].subject], ["ID", version.id], ["開始", time(parsePolicy(version.content).validFrom)], ["最長 Grant 期間", `${parsePolicy(version.content).maxGrantDuration} 秒`], ["作成者", state()!.actions.find(row => row.targetId === version.id && row.kind === "policy_version_create")?.actorHumanId ?? "記録なし"]]}/>
            <Show when={parsePolicy(version.content).rules.length === 0}><p>ルールが空のため、権限を委譲しません。読み取りルールを追加した新しい版を保存し、明示的に承認してください。</p></Show>
            <For each={parsePolicy(version.content).presetBindings ?? []}>{binding => <p>{presetLabel(binding)} · {scopeLabel(binding.resource)} · {binding.effect}（固定版）</p>}</For>
            <For each={parsePolicy(version.content).rules}>{rule => <p>{scopeLabel(rule.resource)} · {rule.operation} · {rule.effect}</p>}</For>
            <For each={state()!.approvals.filter(row => row.policyVersionId === version.id)}>{approval => <Meta rows={[["承認者", approval.humanId], ["承認日時", time(approval.approvedAt)], ["承認根拠", approval.authorityReference]]}/>}</For>
            <Show when={live(version, state()!.now)}><Action title={`ポリシー v${version.version} を取消`} build={() => ({ ...base(version.id), kind: "policy_revoke" })}/></Show>
          </details>}</For></details>
          <button type="button" aria-expanded={editing()} on:click={event => { if (event.currentTarget.isConnected && valid()) setEditing(!editing()); }}>{editing() ? "閉じる" : "ポリシーを作成"}</button>
          <Show when={editing() && basis()} keyed>{_basis => <PolicyEditor initial={latest()} state={() => state()!} provider={provider} catalog={catalog()} providerFailure={providerFailure()} valid={valid} save={policy => void send(policy)} base={base} status={setStatus}/>}</Show>
        </section>
          <Show when={catalog()} keyed fallback={<p>Permission Set を取得できません。既存ポリシーのルールと固定版は保持します。</p>}>{value => <PresetManagement catalog={value} state={state()!} valid={valid} save={savePreset}/>}</Show>
          <details><summary>詳細</summary><Meta rows={[["Human", state()!.humans[0].id], ["Issuer", state()!.humans[0].issuer], ["Subject", state()!.humans[0].subject]]}/></details>
        </article>
        <details><summary>操作履歴</summary><section><h3>操作履歴</h3><For each={state()!.actions}>{row => <details><summary>{time(row.occurredAt)} · {row.kind} · {row.targetHumanId}</summary><Meta rows={[["操作 ID", row.id], ["操作者", row.actorHumanId], ["操作根拠", row.actorAdministratorId], ["セッション", row.actorSessionId], ["対象", row.targetId], ["置換元", row.replacesId ?? "なし"]]}/></details>}</For></section></details>
        <Show when={providerFailure()}><p>外部連携の取得失敗</p></Show>
      </fieldset>
      <Show when={pending() !== undefined && !busy()}><p>{pending()!.kind} · {pending()!.targetHumanId} · {pending()!.targetId}</p><button type="button" on:click={event => { if (active && event.currentTarget.isConnected && !busy() && pending()) void send(pending()!); }}>同じ操作を再送</button><button type="button" on:click={event => { if (event.currentTarget.isConnected) void start(); }}>再取得</button></Show>
    </Show>
  </section>;
}

function PolicyEditor(props: { initial: PolicyVersion | undefined; state: () => AuthorityState; provider: AuthorityProvider; catalog: Catalog | undefined; providerFailure: boolean; valid: () => boolean; save: (body: Mutation) => void; base: (id: string) => { id: string; targetId: string; targetHumanId: string }; status: (status: string) => void }): JSX.Element {
  let active = true; onCleanup(() => { active = false; }); const initial = props.initial; const previous = initial === undefined ? undefined : parsePolicy(initial.content);
  const [rules, setRules] = createSignal<Rule[]>(previous?.rules.map(row => ({ ...row })) ?? []); const [bindings, setBindings] = createSignal<PresetBinding[]>(previous?.presetBindings ?? []);
  let validFrom!: HTMLInputElement; let duration!: HTMLInputElement; let expiry!: HTMLInputElement;
  const initialNow = props.state().now;
  const valid = () => active && props.valid();
  function change(next: Rule[]): void { setBindings(detachChangedBindings({ rules: rules(), presetBindings: bindings() }, next)); setRules(next); }
  function read(): BoundRules { return { rules: rules().map(row => ({ ...row })), ...(bindings().length === 0 && previous?.presetBindings === undefined ? {} : { presetBindings: bindings().map(row => ({ ...row })) }) }; }
  function submit(event: Event): void {
    event.preventDefault(); if (!valid() || !expiry.isConnected) return;
    try {
      if (rules().length === 0) { props.status("ルールを1件以上追加してください。空の下書きは保存できません。"); return; }
      if (rules().some(row => row.effect === "Permit" && props.provider.allowsPermit(row) !== true)) throw new Error("Unsupported Permit");
      const expiresAt = deadline(expiry, props.state().now); const start = Date.parse(validFrom.value) / 1000; const maxGrantDuration = Number(duration.value);
      if (!Number.isSafeInteger(start) || start < 0 || start >= expiresAt || !Number.isSafeInteger(maxGrantDuration) || maxGrantDuration <= 0) throw new Error("Invalid policy time");
      props.save({ ...props.base(createAuthorityId()), kind: "policy_version_create", expiresAt, policy: { delegator: props.state().humans[0].id, principalSet: { kind: "delegator-cli-workloads" }, validFrom: start, maxGrantDuration, ...read() } });
    } catch { props.status("入力を確認してください"); }
  }
  return <section><h3>下書き</h3><p>{initial === undefined ? "新しいポリシーを作成します。保存だけでは効力を持ちません。" : `v${initial.version} の全ルール・効果・期間を引き継ぎます。不要なルールは削除してください。保存だけでは承認済み版を置き換えません。`}</p>
    <p>Permit = 個別承認なしで申請を許可。RequireApproval = 申請ごとに個別承認。Deny = 拒否。一致しない操作は許可しません。組織全体のルールと個別ルールが重なる場合も Deny が優先されます。</p>
    <For each={bindings()}>{binding => <p>{presetLabel(binding)} · {scopeLabel(binding.resource)} · {binding.effect}（固定版）<button type="button" on:click={event => { if (valid() && event.currentTarget.isConnected) setBindings(bindings().filter(value => value !== binding)); }}>参照を解除（ルールは保持）</button></p>}</For>
    <For each={rules()}>{row => { const choices: Effect[] = props.provider.allowsPermit(row) === true ? ["Deny", "RequireApproval", "Permit"] : ["Deny", "RequireApproval"]; return <div class="authority-capability"><span>{scopeLabel(row.resource)} · {row.operation}</span><label>効果<select required value={row.effect} on:change={event => { if (valid() && event.currentTarget.isConnected && choices.includes(event.currentTarget.value as Effect)) change(rules().map(value => value === row ? { ...value, effect: event.currentTarget.value as Effect } : value)); }}><For each={choices}>{value => <option>{value}</option>}</For><Show when={!choices.includes(row.effect)}><option disabled value={row.effect}>{row.effect}</option></Show></select></label><button type="button" on:click={event => { if (valid() && event.currentTarget.isConnected) change(rules().filter(value => capabilityKey(value) !== capabilityKey(row))); }}>削除</button></div>; }}</For>
    <Show when={!props.providerFailure}>{props.provider.editor(document, (capability, effect = "Deny") => { if (valid() && !rules().some(row => capabilityKey(row) === capabilityKey(capability))) setRules([...rules(), { ...capability, effect }]); })}</Show>
    <Show when={props.catalog}>{value => <PresetPicker catalog={value()} resources={props.provider.resources?.() ?? []} add={(preset, resource, effect) => { if (!valid()) return; const next = applyPreset(read(), preset, resource, effect); setRules(next.rules); setBindings(next.presetBindings ?? []); }}/>}</Show>
    <p>ルールの削除・効果変更時は、同じ対象と効果のセット参照を解除します。残りのルールは保持します。</p>
    <form on:submit={submit}><label>適用開始<input ref={validFrom} type="datetime-local" step="1" required value={localDate(previous?.validFrom ?? initialNow)}/></label><label>最長 Grant 期間（秒）<input ref={duration} type="number" min="1" step="1" required value={String(previous?.maxGrantDuration ?? 300)}/></label><label>ポリシー期限<input ref={expiry} type="datetime-local" step="1" required value={localDate(initial?.expiresAt ?? initialNow + 30 * 86400)}/></label>
      <p>日時はこの端末の現地時刻です。最長 Grant 期間は1件の委譲の上限で、発行済み GitHub トークンの有効期間ではありません。</p><button type="submit" on:click={submit}>下書き保存</button>
    </form>
  </section>;
}
