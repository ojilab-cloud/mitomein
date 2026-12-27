import { createSignal, For, onCleanup, Show } from "solid-js";
import { parsePolicy, policyStatus, type AuthorityState, type Effect } from "../authority/model.js";
import type { Catalog, Change, Preset } from "./model.js";

export function presetLabel(preset: Pick<Preset, "name" | "version">): string { return `GitHub / ${preset.name} v${preset.version}`; }

export function PresetPicker(props: { catalog: Catalog; resources: { resource: string; label: string }[]; add: (preset: Preset, resource: string, effect: Effect) => void }) {
  let active = true; onCleanup(() => { active = false; });
  let preset!: HTMLSelectElement; let target!: HTMLSelectElement; let id!: HTMLInputElement; let org!: HTMLSelectElement; let effect!: HTMLSelectElement;
  const [selection, setSelection] = createSignal(props.catalog.presets[0]); const [kind, setKind] = createSignal("repository"); const [status, setStatus] = createSignal("");
  const organizations = props.resources.filter(row => /^github:organization:[1-9][0-9]*$/.test(row.resource));
  const mandatory = () => selection()?.permissions.some(permission => props.catalog.permissions.find(row => row.name === permission.split(":")[0])?.mandatory !== false) ?? true;
  return <section><h3>Permission Set を適用</h3><Show when={selection()} fallback={<p>利用できる Permission Set はありません。</p>}>
    <label>Permission Set<select ref={preset} required on:change={() => { const previous = effect.value; setSelection(props.catalog.presets.find(row => presetLabel(row) === preset.value)); effect.value = mandatory() && previous === "Permit" ? "RequireApproval" : previous; }}><For each={props.catalog.presets}>{row => <option>{presetLabel(row)}</option>}</For></select></label>
    <label>Permission Set 対象<select ref={target} required on:change={() => setKind(target.value)}><For each={["repository", "repositories", "organization"]}>{value => <option>{value}</option>}</For></select></label>
    <label>Permission Set 対象 ID<input ref={id} type="number" min="1" step="1" disabled={kind() !== "repository"}/></label>
    <label>Permission Set 組織<select ref={org} disabled={kind() === "repository"}><For each={organizations}>{row => <option>{row.label}</option>}</For></select></label>
    <label>Permission Set 効果<select ref={effect} required><For each={mandatory() ? ["Deny", "RequireApproval"] : ["Deny", "RequireApproval", "Permit"]}>{value => <option>{value}</option>}</For></select></label>
    <p>{presetLabel(selection()!)}: {selection()!.permissions.join(", ")}。この版の展開ルールを固定します。更新・削除しても既存ポリシーは変わりません。</p>
    <p>repositories は組織の現在・将来の全リポジトリです。個別リポジトリは数値 ID を入力し、組織の対象は連携済みの組織を選んでください。適用は下書きへの追加のみで、保存と版の承認が別途必要です。</p>
    <button type="button" on:click={() => {
      if (!active || !preset.isConnected) return;
      try {
        const value = selection()!; const targetId = target.value === "repository" ? Number(id.value) : Number(organizations.find(row => row.label === org.value)?.resource.split(":")[2]);
        if (!["repository", "repositories", "organization"].includes(target.value) || !Number.isSafeInteger(targetId) || targetId <= 0) throw new Error("対象 ID または連携済みの組織を確認してください");
        const resource = target.value === "organization" ? "organization" : "repository";
        if (!value.permissions.every(permission => { const row = props.catalog.permissions.find(row => row.name === permission.split(":")[0]); return row?.resource === resource && row.levels.includes(permission.split(":")[1]!); })) throw new Error("対象の種類または利用できる権限を確認してください");
        if (!["Deny", "RequireApproval", "Permit"].includes(effect.value) || (effect.value === "Permit" && mandatory())) throw new Error("個別承認が必要です");
        props.add(value, `github:${target.value}:${targetId}`, effect.value as Effect); setStatus("下書きに追加しました");
      } catch (error) { setStatus(error instanceof Error ? error.message : "入力を確認してください"); }
    }}>Permission Set を下書きに追加</button><p role="status">{status()}</p>
  </Show></section>;
}

type Edit = { change: Change; creating: boolean; deleting: boolean };
export function PresetManagement(props: { catalog: Catalog; state: AuthorityState; valid: () => boolean; save: (change: Change) => Promise<void> }) {
  let active = true; onCleanup(() => { active = false; });
  const [edit, setEdit] = createSignal<Edit>(); const [busy, setBusy] = createSignal(false);
  const open = (change: Change, creating: boolean, deleting = false) => { if (active && props.valid() && !busy()) setEdit({ change, creating, deleting }); };
  const usage = () => props.state.policies.flatMap(policy => (parsePolicy(policy.content).presetBindings ?? []).map(binding => ({ binding, policy })));
  return <details><summary>Permission Set 管理</summary>
    <p>セットの保存・複製・更新・削除だけでは権限を付与しません。ポリシーは適用時の版と展開ルールを保持します。削除した名前は再利用できません。</p>
    <details><summary>GitHub の全権限と利用可否</summary><For each={props.catalog.permissions}>{permission => <p>{permission.name} · {permission.resource} · 上限 {permission.level || "なし"} · {permission.resource === "unknown" || permission.levels.length === 0 ? "利用不可" : permission.levels.join(", ")} · {permission.mandatory ? "個別承認必須" : "事前承認可"}</p>}</For></details>
    <button type="button" on:click={event => { if (event.currentTarget.isConnected) open({ provider: "github", name: "", baseVersion: 0, permissions: [] }, true); }}>Permission Set を新規作成</button>
    <For each={props.catalog.presets}>{preset => <article><h3>{presetLabel(preset)} ({preset.builtin ? "組み込み" : "カスタム"})</h3><p>{preset.permissions.join(", ")}</p>
      <button type="button" on:click={event => { if (event.currentTarget.isConnected) open({ provider: "github", name: "", baseVersion: 0, permissions: [...preset.permissions] }, true); }}>{preset.name} を複製</button>
      <Show when={!preset.builtin}><button type="button" on:click={event => { if (event.currentTarget.isConnected) open({ provider: "github", name: preset.name, baseVersion: preset.version, permissions: [...preset.permissions] }, false); }}>{preset.name} を更新</button><button type="button" on:click={event => { if (event.currentTarget.isConnected) open({ provider: "github", name: preset.name, baseVersion: preset.version, permissions: [] }, false, true); }}>{preset.name} を削除</button></Show>
    </article>}</For>
    <details><summary>Permission Set の利用状況</summary><For each={usage()} fallback={<p>参照なし</p>}>{({ binding, policy }) => <p>{presetLabel(binding)} → ポリシー v{policy.version} ({policy.id}, {policyStatus(props.state, policy)}) · {binding.resource} · {binding.effect}</p>}</For></details>
    <h3>CLI からの変更提案</h3><p>提案は15分で期限切れになります。確認して明示的に保存するまで有効になりません。</p>
    <For each={props.catalog.proposals}>{(proposal, index) => <><p>GitHub / {proposal.name} · 基準 v{proposal.baseVersion} · {proposal.permissions.length === 0 ? "削除" : proposal.permissions.join(", ")}</p><button type="button" on:click={event => { if (event.currentTarget.isConnected) open(proposal, proposal.baseVersion === 0, proposal.permissions.length === 0); }}>提案 {index() + 1} を確認</button></>}</For>
    <Show when={edit()} keyed>{value => <PresetEditor edit={value} catalog={props.catalog} valid={() => active && props.valid()} busy={busy} save={async change => { setBusy(true); try { await props.save(change); } finally { if (active) setBusy(false); } }}/>}</Show>
  </details>;
}
function PresetEditor(props: { edit: Edit; catalog: Catalog; valid: () => boolean; busy: () => boolean; save: (change: Change) => Promise<void> }) {
  let active = true; onCleanup(() => { active = false; }); let name!: HTMLInputElement;
  const inputs = new Map<string, HTMLInputElement>(); const [status, setStatus] = createSignal("");
  const { change, creating, deleting } = props.edit;
  const before = props.catalog.presets.find(row => row.name === change.name)?.permissions ?? [];
  const available = props.catalog.permissions.flatMap(permission => permission.levels.map(level => ({ value: `${permission.name}:${level}`, label: `${permission.name}:${level} (${permission.resource}, 上限 ${permission.level || "なし"}${permission.mandatory ? ", 個別承認必須" : ""})`, disabled: permission.resource === "unknown" })));
  const missing = change.permissions.filter(value => !available.some(row => row.value === value));
  async function submit(event: MouseEvent): Promise<void> {
    if (!active || !(event.currentTarget as HTMLElement).isConnected || !props.valid() || props.busy()) return;
    const permissions = deleting ? [] : [...inputs].filter(([, input]) => input.checked).map(([value]) => value);
    const unsupported = permissions.some(value => { const permission = props.catalog.permissions.find(row => row.name === value.split(":")[0]); return permission === undefined || !permission.levels.includes(value.split(":")[1]!); });
    const kinds = new Set(permissions.map(value => props.catalog.permissions.find(row => row.name === value.split(":")[0])?.resource));
    if (!name.checkValidity() || (!deleting && (permissions.length === 0 || unsupported || kinds.size !== 1 || kinds.has("unknown") || kinds.has(undefined)))) { setStatus("名前と同じ種類の権限を確認してください。利用できない権限は削除してください。"); return; }
    try { await props.save({ provider: "github", name: name.value, baseVersion: change.baseVersion, permissions }); } catch (error) { if (active) setStatus(error instanceof Error ? error.message : "保存失敗"); }
  }
  return <section><h3>{deleting ? "Permission Set の削除を確認" : creating ? "Permission Set を作成・複製" : "Permission Set の新しい版"}</h3>
    <label>Permission Set 名<input ref={name} type="text" value={change.name} required pattern="[a-z][a-z0-9-]{0,62}" maxLength={63} disabled={!creating}/></label>
    <p>GitHub / {change.name || "新規"}: {change.baseVersion === 0 ? "新規 v1" : `v${change.baseVersion} → ${deleting ? "削除" : `v${change.baseVersion + 1}`}`}。既存ポリシーへの自動反映はありません。</p>
    <For each={[...new Set([...before, ...change.permissions])]}>{permission => <p>{permission}: {before.includes(permission) ? "あり" : "なし"} → {!deleting && change.permissions.includes(permission) ? "あり" : "なし"}</p>}</For>
    <Show when={!deleting}><For each={available}>{row => <label>{row.label}<input type="checkbox" ref={input => inputs.set(row.value, input)} checked={change.permissions.includes(row.value)} disabled={row.disabled}/></label>}</For><For each={missing}>{value => <label>{value}（現在利用不可・保存前に削除が必要）<input type="checkbox" checked ref={input => inputs.set(value, input)}/></label>}</For></Show>
    <button type="button" disabled={props.busy()} on:click={event => { void submit(event); }}>{deleting ? "Permission Set の削除を確定" : "Permission Set を保存"}</button><p role="status">{status()}</p>
  </section>;
}
