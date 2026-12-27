import { ApiError } from "../requests/api.js";
import { createAuthorityApi, createAuthorityId, type AuthorityApi } from "./api.js";
import { append, button, deadline, field, localDate, node, select, time } from "./forms.js";
import { approved, capabilityKey, live, parsePolicy, policyStatus, ruleDiff,
  type AuthorityState, type Effect, type Human, type Mutation, type PolicyVersion, type Rule } from "./model.js";
import type { AuthorityProvider } from "./provider.js";
import { createPresetApi, type PresetApi } from "../presets/api.js";
import { applyPreset, detachChangedBindings, type BoundRules, type Catalog, type Change, type PresetBinding } from "../presets/model.js";
import { presetLabel, presetManagement, presetPicker } from "../presets/view.js";

class EmptyPolicyError extends Error {}

function scopeLabel(resource: string): string {
  return resource.startsWith("github:repositories:") ? `${resource}（組織の現在・将来の全リポジトリ）` : resource;
}

export interface AuthorityOptions {
  providers?: AuthorityProvider[];
  presetApi?: PresetApi;
  onAccessChange?: (allowed: boolean) => void;
  onLoggedOut?: () => void;
  createId?: () => string;
}
export interface AuthorityScreen {
  show(page: "policy"): void;
  /** Read the owner's Policy before exposing the shell navigation item. */
  start(): Promise<boolean>;
  /** Call on navigation/logout. Retained buttons and late responses become inert. */
  stop(): void;
}

export function mountAuthority(root: HTMLElement, api: AuthorityApi = createAuthorityApi(), options: AuthorityOptions = {}): AuthorityScreen {
  const document = root.ownerDocument;
  const providers = options.providers ?? [];
  const presetApi = options.presetApi ?? createPresetApi();
  let catalog: Catalog | undefined;
  const id = options.createId ?? createAuthorityId;
  let generation = 0;
  let viewVersion = 0;
  let state: AuthorityState | undefined;
  let busy = false;
  let pending: Mutation | undefined;
  let status = "";
  let providerFailure = false;
  let editing: "policy" | undefined;
  type Editor = { element: HTMLElement; basis: string; version: number; renew: (() => void)[] };
  const editors = new Map<string, Editor>();
  let editorContext: Editor | undefined;

  function editor(parent: HTMLElement, human: Human, kind: "policy", basis: string, title: string, build: (parent: HTMLElement) => void): void {
    const key = `${human.id}:${kind}`;
    let cached = editors.get(key);
    if (cached !== undefined && cached.basis !== basis) {
      editors.delete(key); cached = undefined;
      if (editing === kind) editing = undefined;
      status = "競合"; showStatus();
    }
    const token = viewVersion;
    const toggle = button(document, editing === kind ? "閉じる" : title, () => {
      if (token !== viewVersion || busy || pending !== undefined) return;
      editing = editing === kind ? undefined : kind; render();
    });
    toggle.setAttribute("aria-expanded", String(editing === kind));
    append(parent, toggle);
    if (editing !== kind) return;
    if (cached === undefined) {
      cached = { element: node(document, "div"), basis, version: viewVersion, renew: [] };
      editors.set(key, cached); editorContext = cached;
      build(cached.element); editorContext = undefined;
    }
    // Retain the input DOM, but invalidate previously retained submit buttons after every state change.
    cached.version = viewVersion; for (const renew of cached.renew) renew(); append(parent, cached.element);
  }

  function clear(): void { viewVersion++; state = undefined; pending = undefined; busy = false; root.replaceChildren(); }
  function denied(error: unknown): boolean {
    if (!(error instanceof ApiError) || (error.status !== 401 && error.status !== 403)) return false;
    generation++; editors.clear(); editing = undefined; clear(); options.onAccessChange?.(false);
    if (error.status === 401) { append(root, node(document, "p", "未ログイン")); options.onLoggedOut?.(); }
    return true;
  }
  async function refresh(token: number): Promise<boolean> {
    try {
      const next = await api.read();
      if (token !== generation) return false;
      state = next; options.onAccessChange?.(true);
      return true;
    } catch (error) {
      if (token !== generation) return false;
      if (!denied(error)) { state = undefined; status = "取得失敗"; render(); }
      return false;
    }
  }
  async function send(body: Mutation): Promise<void> {
    if (busy || state === undefined) return;
    const token = generation;
    // Snapshot the complete body once, including operation/basis IDs, before a possible communication failure.
    pending = JSON.parse(JSON.stringify(body)) as Mutation;
    busy = true; render();
    try {
      await api.mutate(pending);
      if (token !== generation) return;
      if (body.kind === "policy_version_create") { editors.delete(`${body.targetHumanId}:policy`); editing = undefined; }
      pending = undefined; status = "保存済み";
      await refresh(token);
    } catch (error) {
      if (token !== generation) return;
      if (denied(error)) return;
      if (error instanceof ApiError && error.status === 409) {
        if (body.kind === "policy_version_create") editors.delete(`${body.targetHumanId}:policy`);
        pending = undefined; status = "競合"; await refresh(token);
      } else if (error instanceof ApiError && error.status === 400) {
        pending = undefined; status = "入力を確認してください";
      } else { status = "送信結果不明"; }
    } finally {
      if (token === generation) { busy = false; render(); }
    }
  }
  function action(title: string, build: () => Mutation): HTMLButtonElement {
    const token = viewVersion;
    return button(document, title, () => {
      if (token !== viewVersion || busy || pending !== undefined || state === undefined) return;
      try { void send(build()); } catch (error) { status = error instanceof EmptyPolicyError ? "ルールを1件以上追加してください。空の下書きは保存できません。" : "入力を確認してください"; showStatus(); }
    });
  }
  function submit(parent: HTMLElement, title: string, build: () => Mutation): void {
    const holder = node(document, "div"); append(parent, holder);
    editorContext!.renew.push(() => {
      const save = action(title, build); save.type = "submit"; holder.replaceChildren(save);
    });
  }
  function base(human: Human, targetId: string): { id: string; targetHumanId: string; targetId: string } {
    return { id: id(), targetHumanId: human.id, targetId };
  }
  let message: HTMLElement | undefined;
  function showStatus(): void { if (message !== undefined) message.textContent = status; }
  function meta(parent: HTMLElement, rows: [string, string][]): void {
    const list = node(document, "dl");
    for (const [label, value] of rows) append(list, node(document, "dt", label), node(document, "dd", value));
    append(parent, list);
  }
  function section(parent: HTMLElement, title: string): HTMLElement {
    const child = node(document, "section"); append(child, node(document, "h3", title)); append(parent, child); return child;
  }
  function creator(parent: HTMLElement, targetId: string): void {
    const creation = state!.actions.find(row => row.targetId === targetId && row.kind === "policy_version_create");
    meta(parent, [["作成者", creation?.actorHumanId ?? "記録なし"]]);
  }
  function capabilityEditor(parent: HTMLElement, initial: BoundRules, rules: boolean): () => BoundRules {
    let values = initial.rules.map(row => ({ ...row }));
    let bindings: PresetBinding[] = [...(initial.presetBindings ?? [])];
    const references = node(document, "div"); append(parent, references);
    function detach(next: Rule[]): void {
      bindings = detachChangedBindings({ rules: values, presetBindings: bindings }, next); values = next;
    }
    const list = node(document, "div"); append(parent, list);
    const context = editorContext ?? { version: viewVersion };
    function paint(): void {
      list.replaceChildren(); references.replaceChildren();
      for (const binding of bindings) {
        const line = node(document, "p", `${presetLabel(binding)} · ${scopeLabel(binding.resource)} · ${binding.effect}（固定版）`);
        append(line, button(document, "参照を解除（ルールは保持）", () => {
          if (busy || pending !== undefined || context.version !== viewVersion) return;
          bindings = bindings.filter(value => value !== binding); paint();
        })); append(references, line);
      }
      for (const row of values) {
        const line = node(document, "div"); line.className = "authority-capability";
        append(line, node(document, "span", `${scopeLabel(row.resource)} · ${row.operation}`));
        if (rules) {
          const permit = providers.some(provider => provider.allowsPermit(row) === true);
          const choices: Effect[] = permit ? ["Deny", "RequireApproval", "Permit"] : ["Deny", "RequireApproval"];
          const effect = select(document, line, "効果", choices, row.effect);
          if (!choices.includes(row.effect)) {
            const retained = node(document, "option", row.effect); retained.value = row.effect; retained.disabled = true;
            append(effect, retained); effect.value = row.effect;
          }
          effect.addEventListener("change", () => {
            if (!busy && pending === undefined && context.version === viewVersion && choices.includes(effect.value as Effect)) {
              detach(values.map(value => value === row ? { ...value, effect: effect.value as Effect } : value)); paint();
            }
          });
        }
        append(line, button(document, "削除", () => {
          if (busy || pending !== undefined || context.version !== viewVersion) return;
          detach(values.filter(value => capabilityKey(value) !== capabilityKey(row))); paint();
        })); append(list, line);
      }
    }
    paint();
    if (!providerFailure) for (const provider of providers) append(parent, provider.editor(document, (capability, effect = "Deny") => {
      if (busy || pending !== undefined || context.version !== viewVersion) return;
      if (!values.some(row => capabilityKey(row) === capabilityKey(capability))) values.push({ ...capability, effect });
      paint();
    }));
    if (catalog !== undefined) presetPicker(parent, catalog, providers.flatMap(provider => provider.resources?.() ?? []), (preset, resource, effect) => {
      if (busy || pending !== undefined || context.version !== viewVersion) return;
      const next = applyPreset({ rules: values, presetBindings: bindings }, preset, resource, effect);
      values = next.rules; bindings = next.presetBindings ?? []; paint();
    });
    return () => {
      if (rules && values.some(row => row.effect === "Permit" && !providers.some(provider => provider.allowsPermit(row) === true))) throw new Error("Unsupported Permit");
      return { rules: values.map(row => ({ ...row })), ...(bindings.length === 0 && initial.presetBindings === undefined ? {} : { presetBindings: bindings.map(row => ({ ...row })) }) };
    };
  }
  function policy(parent: HTMLElement, human: Human): void {
    const container = node(document, "section"); append(parent, container);
    const versions = state!.policies.filter(row => parsePolicy(row.content).delegator === human.id).sort((a, b) => b.version - a.version);
    const active = versions.find(row => approved(state!, row));
    append(container, node(document, "p", active === undefined ? "なし" : `${policyStatus(state!, active)} · v${active.version} · ${time(active.expiresAt)}`));
    if (active !== undefined && parsePolicy(active.content).rules.length === 0) append(container, node(document, "p", "ルールが空のため、権限を委譲しません。新しい版にルールを追加し、保存後に承認してください。"));
    const unapproved = versions.filter(row => policyStatus(state!, row) === "未承認");
    if (unapproved.length > 0) {
      const pendingDetails = node(document, "details");
      append(pendingDetails, node(document, "summary", `未承認 ${unapproved.length}`));
      for (const version of unapproved) approvalView(pendingDetails, human, version, versions.find(row => row.policyId === version.policyId && approved(state!, row)));
      append(container, pendingDetails);
    }
    const history = node(document, "details"); append(history, node(document, "summary", "ポリシーの詳細")); append(container, history);
    for (const version of versions) {
      const details = node(document, "details");
      append(details, node(document, "summary", `v${version.version} · ${policyStatus(state!, version)} · ${time(version.expiresAt)}`));
      const content = parsePolicy(version.content);
      meta(details, [["対象者", humanLabel(human)], ["ID", version.id], ["開始", time(content.validFrom)], ["最長 Grant 期間", `${content.maxGrantDuration} 秒`]]); creator(details, version.id);
      if (content.rules.length === 0) append(details, node(document, "p", "ルールが空のため、権限を委譲しません。読み取りルールを追加した新しい版を保存し、明示的に承認してください。"));
      for (const binding of content.presetBindings ?? []) append(details, node(document, "p", `${presetLabel(binding)} · ${scopeLabel(binding.resource)} · ${binding.effect}（固定版）`));
      for (const rule of content.rules) append(details, node(document, "p", `${scopeLabel(rule.resource)} · ${rule.operation} · ${rule.effect}`));
      for (const approval of state!.approvals.filter(row => row.policyVersionId === version.id)) meta(details, [["承認者", approval.humanId], ["承認日時", time(approval.approvedAt)], ["承認根拠", approval.authorityReference]]);
      if (live(version, state!.now)) append(details, action(`ポリシー v${version.version} を取消`, () => ({ ...base(human, version.id), kind: "policy_revoke" })));
      append(history, details);
    }
    const latest = versions.find(row => live(row, state!.now));
    editor(container, human, "policy", latest?.id ?? "", "ポリシーを作成", parent => {
      const draft = section(parent, "下書き");
      const previous = latest === undefined ? undefined : parsePolicy(latest.content);
      append(draft, node(document, "p", latest === undefined ? "新しいポリシーを作成します。保存だけでは効力を持ちません。" : `v${latest.version} の全ルール・効果・期間を引き継ぎます。不要なルールは削除してください。保存だけでは承認済み版を置き換えません。`));
      append(draft, node(document, "p", "Permit = 個別承認なしで申請を許可。RequireApproval = 申請ごとに個別承認。Deny = 拒否。一致しない操作は許可しません。組織全体のルールと個別ルールが重なる場合も Deny が優先されます。"));
      const read = capabilityEditor(draft, previous ?? { rules: [] }, true);
      append(draft, node(document, "p", "ルールの削除・効果変更時は、同じ対象と効果のセット参照を解除します。残りのルールは保持します。"));
      const form = node(document, "form");
      const validFrom = field(document, form, "適用開始", "datetime-local", localDate(previous?.validFrom ?? state!.now)); validFrom.step = "1";
      const maxDuration = field(document, form, "最長 Grant 期間（秒）", "number", String(previous?.maxGrantDuration ?? 300));
      const expiry = field(document, form, "ポリシー期限", "datetime-local", localDate(latest?.expiresAt ?? state!.now + 30 * 86400)); expiry.step = "1";
      append(form, node(document, "p", "日時はこの端末の現地時刻です。最長 Grant 期間は1件の委譲の上限で、発行済み GitHub トークンの有効期間ではありません。"));
      submit(form, "下書き保存", () => {
        const expanded = read();
        if (expanded.rules.length === 0) throw new EmptyPolicyError();
        const expiresAt = deadline(expiry, state!.now);
        const start = Date.parse(validFrom.value) / 1000;
        const duration = Number(maxDuration.value);
        if (!Number.isSafeInteger(start) || start < 0 || start >= expiresAt || !Number.isSafeInteger(duration) || duration <= 0) throw new Error("Invalid policy time");
        return { ...base(human, id()), kind: "policy_version_create", expiresAt, policy: { delegator: human.id, principalSet: { kind: "delegator-cli-workloads" }, validFrom: start, maxGrantDuration: duration, ...expanded } };
      });
      form.addEventListener("submit", event => { event.preventDefault(); }); append(draft, form);
    });
  }
  function approvalView(parent: HTMLElement, human: Human, version: PolicyVersion, current: PolicyVersion | undefined): void {
    const diff = section(parent, "承認差分");
    meta(diff, [["対象者", humanLabel(human)], ["適用開始", time(parsePolicy(version.content).validFrom)], ["期限", time(version.expiresAt)], ["最長 Grant 期間", `${parsePolicy(version.content).maxGrantDuration} 秒`]]);
    if (current !== undefined) {
      const before = parsePolicy(current.content); const after = parsePolicy(version.content);
      const changes: [string, string][] = [];
      if (before.validFrom !== after.validFrom) changes.push(["適用開始の変更", `${time(before.validFrom)} → ${time(after.validFrom)}`]);
      if (current.expiresAt !== version.expiresAt) changes.push(["期限の変更", `${time(current.expiresAt)} → ${time(version.expiresAt)}`]);
      if (before.maxGrantDuration !== after.maxGrantDuration) changes.push(["最長 Grant 期間の変更", `${before.maxGrantDuration} → ${after.maxGrantDuration} 秒`]);
      if (changes.length > 0) meta(diff, changes);
    }
    append(diff, node(document, "p", `${current === undefined ? "承認済み版なし" : `v${current.version}`} → v${version.version}`));
    const changes = ruleDiff(current === undefined ? [] : parsePolicy(current.content).rules, parsePolicy(version.content).rules);
    for (const change of changes) append(diff, node(document, "p", `${scopeLabel(change.capability.resource)} · ${change.capability.operation} · ${change.before ?? "なし"} → ${change.after ?? "なし"}`));
    if (changes.length === 0) append(diff, node(document, "p", "能力・効果の変更なし"));
    const beforeBindings = current === undefined ? [] : parsePolicy(current.content).presetBindings ?? [];
    const afterBindings = parsePolicy(version.content).presetBindings ?? [];
    for (const [label, from, to] of [["セット参照を削除", beforeBindings, afterBindings], ["セット参照を追加", afterBindings, beforeBindings]] as const) {
      for (const binding of from) if (!to.some(value => JSON.stringify(value) === JSON.stringify(binding))) append(diff, node(document, "p", `${label}: ${presetLabel(binding)} · ${scopeLabel(binding.resource)} · ${binding.effect}（固定版）`));
    }
    append(diff, node(document, "p", "この版の対象・操作・効果・期間を承認します。Permit の申請は個別承認なしで進みます。組織全体の対象には今後作成・移管されるリポジトリも含みます。"));
    append(diff, action(`ポリシー v${version.version} を承認`, () => ({ ...base(human, version.id), kind: "policy_approve", expiresAt: version.expiresAt, replacesId: current?.id ?? null })));
  }
  function humanLabel(human: Human): string {
    return human.subject;
  }
  function render(): void {
    viewVersion++;
    root.replaceChildren();
    message = node(document, "p", status); message.setAttribute("role", "status"); append(root, message);
    if (state === undefined) {
      const token = generation;
      append(root, button(document, "再取得", () => { if (token === generation && !busy) void start(); })); return;
    }
    append(root, node(document, "h1", "ポリシー"));
    const controls = node(document, "fieldset"); controls.disabled = busy || pending !== undefined; append(root, controls);
    const token = viewVersion;
    append(controls, button(document, "再取得", () => { if (token === viewVersion && !busy && pending === undefined) void start(); }));
    const human = state.humans[0];
    if (human !== undefined) {
      const detail = node(document, "article"); append(controls, detail);
      policy(detail, human);
      if (catalog !== undefined) presetManagement(detail, catalog, state, () => token === viewVersion && !busy && pending === undefined, async change => savePreset(change));
      else append(detail, node(document, "p", "Permission Set を取得できません。既存ポリシーのルールと固定版は保持します。"));
      const advanced = node(document, "details"); append(advanced, node(document, "summary", "詳細")); append(detail, advanced);
      meta(advanced, [["Human", human.id], ["Issuer", human.issuer], ["Subject", human.subject]]);
    }
    const auditDetails = node(document, "details"); append(auditDetails, node(document, "summary", "操作履歴")); append(controls, auditDetails);
    const audit = section(auditDetails, "操作履歴");
    for (const row of state.actions) {
      const details = node(document, "details"); append(details, node(document, "summary", `${time(row.occurredAt)} · ${row.kind} · ${row.targetHumanId}`));
      meta(details, [["操作 ID", row.id], ["操作者", row.actorHumanId], ["操作根拠", row.actorAdministratorId], ["セッション", row.actorSessionId], ["対象", row.targetId], ["置換元", row.replacesId ?? "なし"]]); append(audit, details);
    }
    if (providerFailure) append(controls, node(document, "p", "外部連携の取得失敗"));
    if (pending !== undefined && !busy) {
      const retry = pending;
      append(root, node(document, "p", `${retry.kind} · ${retry.targetHumanId} · ${retry.targetId}`));
      append(root, button(document, "同じ操作を再送", () => { if (token === viewVersion && !busy && pending === retry) void send(retry); }));
      append(root, button(document, "再取得", () => { if (token === viewVersion && !busy) void start(); }));
    }
  }
  async function savePreset(change: Change): Promise<void> {
    const token = generation;
    try {
      await presetApi.save(change);
      if (token !== generation) return;
      const next = await presetApi.read();
      if (token !== generation) return;
      catalog = next;
      status = "Permission Set を保存しました。ポリシーは変更していません。"; render();
    } catch (error) {
      if (token !== generation || denied(error)) return;
      if (error instanceof ApiError && error.status === 409) throw new Error("競合: 再取得し、最新の版を確認してから保存してください。");
      if (error instanceof ApiError && error.status === 400) throw new Error("入力を確認してください。利用できない権限や古い提案は保存できません。");
      throw new Error("送信結果不明: 再取得して保存結果を確認してください。自動再送はしません。");
    }
  }
  async function start(): Promise<boolean> {
    const token = ++generation; clear(); status = ""; root.replaceChildren();
    if (!await refresh(token) || token !== generation) return false;
    providerFailure = false; catalog = undefined;
    try { const next = await presetApi.read(); if (token !== generation) return false; catalog = next; }
    catch (error) { if (token !== generation || denied(error)) return false; }
    if (token !== generation) return false;
    try { await Promise.all(providers.map(provider => provider.load())); }
    catch (error) {
      if (token !== generation) return false;
      if (denied(error)) return false;
      providerFailure = true;
    }
    if (token !== generation) return false;
    render(); return true;
  }
  return { start, show() { if (state !== undefined) render(); }, stop() { generation++; editors.clear(); editing = undefined; clear(); } };
}
