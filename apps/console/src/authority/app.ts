import { ApiError } from "../requests/api.js";
import { createAuthorityApi, createAuthorityId, type AuthorityApi } from "./api.js";
import { append, button, deadline, field, localDate, node, select, time } from "./forms.js";
import { approved, capabilityKey, live, parseCapabilities, parsePolicy, policyStatus, record, ruleDiff,
  type AuthorityState, type Capability, type Effect, type Human, type Mutation, type PolicyVersion, type Rule } from "./model.js";
import type { AuthorityProvider } from "./provider.js";

export interface AuthorityOptions {
  providers?: AuthorityProvider[];
  onAccessChange?: (allowed: boolean) => void;
  onLoggedOut?: () => void;
  createId?: () => string;
}
export interface AuthorityScreen {
  show(page: "delegation" | "policy"): void;
  /** Probe/read before exposing the shell navigation item. Returns false for non-administrators. */
  start(): Promise<boolean>;
  /** Call on navigation/logout. Retained buttons and late responses become inert. */
  stop(): void;
}

export function mountAuthority(root: HTMLElement, api: AuthorityApi = createAuthorityApi(), options: AuthorityOptions = {}): AuthorityScreen {
  const document = root.ownerDocument;
  const providers = options.providers ?? [];
  const id = options.createId ?? createAuthorityId;
  let generation = 0;
  let viewVersion = 0;
  let state: AuthorityState | undefined;
  let selected: string | undefined;
  let busy = false;
  let pending: Mutation | undefined;
  let status = "";
  let providerFailure = false;
  let page: "delegation" | "policy" = "delegation";
  let editing: "delegation" | "policy" | undefined;
  type Editor = { element: HTMLElement; basis: string; version: number; renew: (() => void)[] };
  const editors = new Map<string, Editor>();
  let editorContext: Editor | undefined;

  function editor(parent: HTMLElement, human: Human, kind: "delegation" | "policy", basis: string, title: string, build: (parent: HTMLElement) => void): void {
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

  function clear(): void { viewVersion++; state = undefined; selected = undefined; pending = undefined; busy = false; root.replaceChildren(); }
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
      editors.delete(`${body.targetHumanId}:${body.kind === "delegation_set" ? "delegation" : body.kind === "policy_version_create" ? "policy" : ""}`);
      if (body.kind === "delegation_set" || body.kind === "policy_version_create") editing = undefined;
      pending = undefined; status = "保存済み";
      await refresh(token);
    } catch (error) {
      if (token !== generation) return;
      if (denied(error)) return;
      if (error instanceof ApiError && error.status === 409) {
        if (body.kind === "delegation_set") editors.delete(`${body.targetHumanId}:delegation`);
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
      try { void send(build()); } catch { status = "入力を確認してください"; showStatus(); }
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
    const creation = state!.actions.find(row => row.targetId === targetId && (row.kind === "delegation_set" || row.kind === "policy_version_create"));
    meta(parent, [["作成者", creation?.actorHumanId ?? "記録なし"]]);
  }
  function capabilityEditor(parent: HTMLElement, initial: Rule[], rules: boolean): () => Rule[] {
    let values = initial.map(row => ({ ...row }));
    const list = node(document, "div"); append(parent, list);
    const context = editorContext ?? { version: viewVersion };
    function paint(): void {
      list.replaceChildren();
      for (const row of values) {
        const line = node(document, "div"); line.className = "authority-capability";
        append(line, node(document, "span", `${row.resource} · ${row.operation}`));
        if (rules) {
          const permit = providers.some(provider => provider.allowsPermit(row) === true);
          const choices: Effect[] = permit ? ["Deny", "RequireApproval", "Permit"] : ["Deny", "RequireApproval"];
          const effect = select(document, line, "効果", choices, row.effect);
          if (!choices.includes(row.effect)) {
            const retained = node(document, "option", row.effect); retained.value = row.effect; retained.disabled = true;
            append(effect, retained); effect.value = row.effect;
          }
          effect.addEventListener("change", () => { if (!busy && pending === undefined && context.version === viewVersion && choices.includes(effect.value as Effect)) row.effect = effect.value as Effect; });
        }
        append(line, button(document, "削除", () => {
          if (busy || pending !== undefined || context.version !== viewVersion) return;
          values = values.filter(value => capabilityKey(value) !== capabilityKey(row)); paint();
        })); append(list, line);
      }
    }
    paint();
    if (!providerFailure) for (const provider of providers) append(parent, provider.editor(document, capability => {
      if (busy || pending !== undefined || context.version !== viewVersion) return;
      if (!values.some(row => capabilityKey(row) === capabilityKey(capability))) values.push({ ...capability, effect: "Deny" });
      paint();
    }));
    return () => {
      if (rules && values.some(row => row.effect === "Permit" && !providers.some(provider => provider.allowsPermit(row) === true))) throw new Error("Unsupported Permit");
      return values.map(row => ({ ...row }));
    };
  }
  function delegation(parent: HTMLElement, human: Human): void {
    const sectionNode = node(document, "section"); append(parent, sectionNode);
    const rows = state!.delegations.filter(row => row.humanId === human.id).sort((a, b) => b.version - a.version);
    const current = rows.find(row => live(row, state!.now));
    append(sectionNode, node(document, "p", current === undefined ? "なし" : `有効 · v${current.version} · ${time(current.expiresAt)}`));
    const history = node(document, "details"); append(history, node(document, "summary", "委譲の詳細")); append(sectionNode, history);
    for (const row of rows) {
      const detail = node(document, "details"); append(detail, node(document, "summary", `v${row.version} · ${row.revokedAt !== null ? "取消済み" : live(row, state!.now) ? "有効" : "期限切れ"} · ${time(row.expiresAt)}`));
      meta(detail, [["対象者", humanLabel(human)], ["ID", row.id], ["根拠", row.authorityReference]]); creator(detail, row.id);
      for (const capability of parseCapabilities(record(JSON.parse(row.scope)).capabilities)) append(detail, node(document, "p", `${capability.resource} · ${capability.operation}`));
      if (row === current) append(detail, action("委譲を取消", () => ({ ...base(human, row.id), kind: "delegation_revoke" })));
      append(history, detail);
    }
    editor(sectionNode, human, "delegation", current?.id ?? "", current === undefined ? "委譲を作成" : "委譲を編集", parent => {
      const basis = current?.id ?? null;
      const capabilities = current === undefined ? [] : parseCapabilities(record(JSON.parse(current.scope)).capabilities);
      const read = capabilityEditor(parent, capabilities.map(row => ({ ...row, effect: "Deny" })), false);
      const form = node(document, "form");
      const expiry = field(document, form, "委譲期限", "datetime-local", current === undefined ? "" : localDate(current.expiresAt)); expiry.step = "1";
      submit(form, current === undefined ? "委譲を登録" : "委譲を置換", () => ({ ...base(human, id()), kind: "delegation_set", capabilities: read().map(({ resource, operation }) => ({ resource, operation })), expiresAt: deadline(expiry, state!.now), replacesId: basis }));
      form.addEventListener("submit", event => { event.preventDefault(); });
      append(parent, form);
    });
  }
  function policy(parent: HTMLElement, human: Human): void {
    const container = node(document, "section"); append(parent, container);
    const versions = state!.policies.filter(row => parsePolicy(row.content).delegator === human.id).sort((a, b) => b.version - a.version);
    const active = versions.find(row => approved(state!, row));
    append(container, node(document, "p", active === undefined ? "なし" : `${policyStatus(state!, active)} · v${active.version} · ${time(active.expiresAt)}`));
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
      for (const rule of content.rules) append(details, node(document, "p", `${rule.resource} · ${rule.operation} · ${rule.effect}`));
      for (const approval of state!.approvals.filter(row => row.policyVersionId === version.id)) meta(details, [["承認者", approval.humanId], ["承認日時", time(approval.approvedAt)], ["承認根拠", approval.authorityReference]]);
      if (live(version, state!.now)) append(details, action(`ポリシー v${version.version} を取消`, () => ({ ...base(human, version.id), kind: "policy_revoke" })));
      append(history, details);
    }
    const latest = versions.find(row => live(row, state!.now));
    const delegation = state!.delegations.find(row => row.humanId === human.id && live(row, state!.now));
    editor(container, human, "policy", JSON.stringify([latest?.id ?? null, delegation?.id ?? null]), "ポリシーを作成", parent => {
      const draft = section(parent, "下書き");
      const initial = latest === undefined ? [] : parsePolicy(latest.content).rules;
      const capabilities = delegation === undefined ? [] : parseCapabilities(record(JSON.parse(delegation.scope)).capabilities);
      const rules = [...initial, ...capabilities.filter(capability => !initial.some(row => capabilityKey(row) === capabilityKey(capability))).map(row => ({ ...row, effect: "Deny" as const }))];
      const read = capabilityEditor(draft, rules, true);
      const form = node(document, "form");
      const validFrom = field(document, form, "適用開始", "datetime-local", localDate(state!.now)); validFrom.step = "1";
      const maxDuration = field(document, form, "最長 Grant 期間（秒）", "number", latest === undefined ? "" : String(parsePolicy(latest.content).maxGrantDuration));
      const expiry = field(document, form, "ポリシー期限", "datetime-local"); expiry.step = "1";
      submit(form, "下書き保存", () => {
        const expiresAt = deadline(expiry, state!.now);
        const start = Date.parse(validFrom.value) / 1000;
        const duration = Number(maxDuration.value);
        if (!Number.isSafeInteger(start) || start < 0 || start >= expiresAt || !Number.isSafeInteger(duration) || duration <= 0) throw new Error("Invalid policy time");
        return { ...base(human, id()), kind: "policy_version_create", expiresAt, policy: { delegator: human.id, principalSet: { kind: "delegator-cli-workloads" }, validFrom: start, maxGrantDuration: duration, rules: read() } };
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
    for (const change of changes) append(diff, node(document, "p", `${change.capability.resource} · ${change.capability.operation} · ${change.before ?? "なし"} → ${change.after ?? "なし"}`));
    if (changes.length === 0) append(diff, node(document, "p", "能力・効果の変更なし"));
    append(diff, action(`ポリシー v${version.version} を承認`, () => ({ ...base(human, version.id), kind: "policy_approve", expiresAt: version.expiresAt, replacesId: current?.id ?? null })));
  }
  function humanLabel(human: Human): string {
    return state!.humans.some(row => row.id !== human.id && row.subject === human.subject)
      ? `${human.subject} · ${human.issuer} · ${human.id}` : human.subject;
  }
  function render(): void {
    viewVersion++;
    root.replaceChildren();
    message = node(document, "p", status); message.setAttribute("role", "status"); append(root, message);
    if (state === undefined) {
      const token = generation;
      append(root, button(document, "再取得", () => { if (token === generation && !busy) void start(); })); return;
    }
    append(root, node(document, "h1", page === "delegation" ? "委譲権限" : "ポリシー"));
    const controls = node(document, "fieldset"); controls.disabled = busy || pending !== undefined; append(root, controls);
    const token = viewVersion;
    append(controls, button(document, "再取得", () => { if (token === viewVersion && !busy && pending === undefined) void start(); }));
    if (selected === undefined || !state.humans.some(row => row.id === selected)) selected = state.humans[0]?.id;
    const list = node(document, "ul");
    if (state.humans.length > 1) append(controls, list);
    for (const human of state.humans.length > 1 ? state.humans : []) {
      const row = node(document, "li");
      const delegation = state.delegations.find(value => value.humanId === human.id && live(value, state!.now));
      const policies = state.policies.filter(value => parsePolicy(value.content).delegator === human.id);
      const policy = policies.find(value => approved(state!, value));
      const choose = button(document, humanLabel(human), () => {
        if (token !== viewVersion || busy || pending !== undefined) return;
        selected = human.id; editing = undefined; status = ""; render();
      });
      choose.setAttribute("aria-pressed", String(selected === human.id));
      append(row, choose, node(document, "p", page === "delegation"
        ? `委譲 ${delegation === undefined ? "なし" : `v${delegation.version} · ${time(delegation.expiresAt)}`}`
        : `ポリシー ${policy === undefined ? "なし" : `v${policy.version} · ${time(policy.expiresAt)}`} · 未承認 ${policies.filter(value => policyStatus(state!, value) === "未承認").length}`)); append(list, row);
    }
    const human = state.humans.find(row => row.id === selected);
    if (human !== undefined) {
      const detail = node(document, "article"); append(controls, detail);
      if (state.humans.length > 1) append(detail, node(document, "h2", humanLabel(human)));
      if (page === "delegation") delegation(detail, human); else policy(detail, human);
      const advanced = node(document, "details"); append(advanced, node(document, "summary", "詳細")); append(detail, advanced);
      meta(advanced, [["Human", human.id], ["Issuer", human.issuer], ["Subject", human.subject]]);
      const admins = section(advanced, "管理者");
      const current = state.administrators.find(row => row.humanId === human.id && row.revokedAt === null && row.grantedAt <= state!.now);
      append(admins, node(document, "p", current === undefined ? "未任命" : "任命済み"));
      if (current === undefined) append(admins, action("管理者に任命", () => ({ ...base(human, id()), kind: "administrator_grant" })));
      else {
        meta(admins, [["ID", current.id], ["根拠", current.authorityReference]]);
        append(admins, action("管理者を解任", () => ({ ...base(human, current.id), kind: "administrator_revoke" })));
      }
    }
    const auditDetails = node(document, "details"); append(auditDetails, node(document, "summary", "操作履歴")); append(controls, auditDetails);
    const audit = section(auditDetails, "操作履歴");
    for (const row of state.actions) {
      const details = node(document, "details"); append(details, node(document, "summary", `${time(row.occurredAt)} · ${row.kind} · ${row.targetHumanId}`));
      meta(details, [["操作 ID", row.id], ["操作者", row.actorHumanId], ["管理者根拠", row.actorAdministratorId], ["セッション", row.actorSessionId], ["対象", row.targetId], ["置換元", row.replacesId ?? "なし"]]); append(audit, details);
    }
    if (providerFailure) append(controls, node(document, "p", "外部連携の取得失敗"));
    if (pending !== undefined && !busy) {
      const retry = pending;
      append(root, node(document, "p", `${retry.kind} · ${retry.targetHumanId} · ${retry.targetId}`));
      append(root, button(document, "同じ操作を再送", () => { if (token === viewVersion && !busy && pending === retry) void send(retry); }));
      append(root, button(document, "再取得", () => { if (token === viewVersion && !busy) void start(); }));
    }
  }
  async function start(): Promise<boolean> {
    const previous = selected;
    const token = ++generation; clear(); selected = previous; status = ""; root.replaceChildren();
    if (!await refresh(token) || token !== generation) return false;
    providerFailure = false;
    try { await Promise.all(providers.map(provider => provider.load())); }
    catch (error) {
      if (token !== generation) return false;
      if (denied(error)) return false;
      providerFailure = true;
    }
    if (token !== generation) return false;
    render(); return true;
  }
  return { start, show(next) { page = next; if (state !== undefined) render(); }, stop() { generation++; editors.clear(); editing = undefined; clear(); } };
}
