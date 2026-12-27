import { append, button, field, node, select } from "../authority/forms.js";
import { parsePolicy, policyStatus, type AuthorityState, type Effect } from "../authority/model.js";
import type { Catalog, Change, Preset } from "./model.js";

export function presetLabel(preset: Pick<Preset, "name" | "version">): string { return `GitHub / ${preset.name} v${preset.version}`; }

export function presetPicker(parent: HTMLElement, catalog: Catalog, resources: { resource: string; label: string }[], add: (preset: Preset, resource: string, effect: Effect) => void): void {
  const document = parent.ownerDocument;
  const section = node(document, "section"); append(section, node(document, "h3", "Permission Set を適用")); append(parent, section);
  if (catalog.presets.length === 0) { append(section, node(document, "p", "利用できる Permission Set はありません。")); return; }
  const preset = select(document, section, "Permission Set", catalog.presets.map(presetLabel));
  const target = select(document, section, "Permission Set 対象", ["repository", "repositories", "organization"]);
  const id = field(document, section, "Permission Set 対象 ID", "number"); id.required = false;
  const organizations = resources.filter(row => /^github:organization:[1-9][0-9]*$/.test(row.resource));
  const organization = select(document, section, "Permission Set 組織", organizations.map(row => row.label)); organization.required = false; organization.disabled = true;
  target.addEventListener("change", () => { id.disabled = target.value !== "repository"; organization.disabled = target.value === "repository"; });
  const effect = select(document, section, "Permission Set 効果", ["Deny", "RequireApproval", "Permit"]);
  const detail = node(document, "p"); const status = node(document, "p"); status.setAttribute("role", "status");
  function selected(): Preset { return catalog.presets.find(row => presetLabel(row) === preset.value)!; }
  function update(): void {
    const value = selected();
    const mandatory = value.permissions.some(permission => catalog.permissions.find(row => row.name === permission.split(":")[0])?.mandatory !== false);
    const previous = effect.value;
    effect.replaceChildren();
    for (const choice of mandatory ? ["Deny", "RequireApproval"] : ["Deny", "RequireApproval", "Permit"]) { const option = node(document, "option", choice); option.value = choice; append(effect, option); }
    effect.value = mandatory && previous === "Permit" ? "RequireApproval" : previous;
    detail.textContent = `${presetLabel(value)}: ${value.permissions.join(", ")}。この版の展開ルールを固定します。更新・削除しても既存ポリシーは変わりません。`;
  }
  preset.addEventListener("change", update); update();
  append(section, detail, node(document, "p", "repositories は組織の現在・将来の全リポジトリです。個別リポジトリは数値 ID を入力し、組織の対象は連携済みの組織を選んでください。適用は下書きへの追加のみで、保存と版の承認が別途必要です。"));
  append(section, button(document, "Permission Set を下書きに追加", () => {
    try {
      const value = selected();
      const targetId = target.value === "repository" ? Number(id.value) : Number(organizations.find(row => row.label === organization.value)?.resource.split(":")[2]);
      if (!Number.isSafeInteger(targetId) || targetId <= 0) throw new Error("対象 ID または連携済みの組織を確認してください");
      const kind = target.value === "organization" ? "organization" : "repository";
      if (!value.permissions.every(permission => { const row = catalog.permissions.find(row => row.name === permission.split(":")[0]); return row?.resource === kind && row.levels.includes(permission.split(":")[1]!); })) throw new Error("対象の種類または利用できる権限を確認してください");
      if (effect.value === "Permit" && value.permissions.some(permission => catalog.permissions.find(row => row.name === permission.split(":")[0])?.mandatory !== false)) throw new Error("個別承認が必要です");
      add(value, `github:${target.value}:${targetId}`, effect.value as Effect); status.textContent = "下書きに追加しました";
    } catch (error) { status.textContent = error instanceof Error ? error.message : "入力を確認してください"; }
  }), status);
}

export function presetManagement(parent: HTMLElement, catalog: Catalog, state: AuthorityState, valid: () => boolean, save: (change: Change) => Promise<void>): void {
  const document = parent.ownerDocument;
  const section = node(document, "details"); append(section, node(document, "summary", "Permission Set 管理")); append(parent, section);
  append(section, node(document, "p", "セットの保存・複製・更新・削除だけでは権限を付与しません。ポリシーは適用時の版と展開ルールを保持します。削除した名前は再利用できません。"));
  const permissions = node(document, "details"); append(permissions, node(document, "summary", "GitHub の全権限と利用可否")); append(section, permissions);
  for (const permission of catalog.permissions) append(permissions, node(document, "p", `${permission.name} · ${permission.resource} · 上限 ${permission.level || "なし"} · ${permission.resource === "unknown" || permission.levels.length === 0 ? "利用不可" : permission.levels.join(", ")} · ${permission.mandatory ? "個別承認必須" : "事前承認可"}`));
  const editor = node(document, "section");
  let busy = false;
  let revision = 0;
  function edit(change: Change, creating: boolean, deleting = false): void {
    if (!valid() || busy) return;
    const token = ++revision;
    editor.replaceChildren();
    append(editor, node(document, "h3", deleting ? "Permission Set の削除を確認" : creating ? "Permission Set を作成・複製" : "Permission Set の新しい版"));
    const name = field(document, editor, "Permission Set 名", "text", change.name); name.pattern = "[a-z][a-z0-9-]{0,62}"; name.maxLength = 63; name.disabled = !creating;
    append(editor, node(document, "p", `GitHub / ${change.name || "新規"}: ${change.baseVersion === 0 ? "新規 v1" : `v${change.baseVersion} → ${deleting ? "削除" : `v${change.baseVersion + 1}`}`}。既存ポリシーへの自動反映はありません。`));
    const before = catalog.presets.find(row => row.name === change.name)?.permissions ?? [];
    for (const permission of new Set([...before, ...change.permissions])) append(editor, node(document, "p", `${permission}: ${before.includes(permission) ? "あり" : "なし"} → ${!deleting && change.permissions.includes(permission) ? "あり" : "なし"}`));
    const inputs = new Map<string, HTMLInputElement>();
    if (!deleting) {
      for (const permission of catalog.permissions) for (const level of permission.levels) {
        const value = `${permission.name}:${level}`;
        const input = field(document, editor, `${value} (${permission.resource}, 上限 ${permission.level || "なし"}${permission.mandatory ? ", 個別承認必須" : ""})`, "checkbox");
        input.required = false; input.checked = change.permissions.includes(value); input.disabled = permission.resource === "unknown";
        inputs.set(value, input);
      }
      for (const value of change.permissions.filter(value => !inputs.has(value))) {
        const input = field(document, editor, `${value}（現在利用不可・保存前に削除が必要）`, "checkbox");
        input.required = false; input.checked = true; inputs.set(value, input);
      }
    }
    const status = node(document, "p"); status.setAttribute("role", "status");
    const submit = button(document, deleting ? "Permission Set の削除を確定" : "Permission Set を保存", () => {
      if (!valid() || busy || token !== revision) return;
      const permissions = deleting ? [] : [...inputs].filter(([, input]) => input.checked).map(([value]) => value);
      const unsupported = permissions.some(value => { const permission = catalog.permissions.find(row => row.name === value.split(":")[0]); return permission === undefined || !permission.levels.includes(value.split(":")[1]!); });
      const kinds = new Set(permissions.map(value => catalog.permissions.find(row => row.name === value.split(":")[0])?.resource));
      if (!name.checkValidity() || (!deleting && (permissions.length === 0 || unsupported || kinds.size !== 1 || kinds.has("unknown") || kinds.has(undefined)))) {
        status.textContent = "名前と同じ種類の権限を確認してください。利用できない権限は削除してください。"; return;
      }
      busy = true; submit.disabled = true;
      void save({ provider: "github", name: name.value, baseVersion: change.baseVersion, permissions }).catch(error => {
        status.textContent = error instanceof Error ? error.message : "保存失敗";
      }).finally(() => { busy = false; submit.disabled = false; });
    });
    append(editor, submit, status);
  }
  append(section, button(document, "Permission Set を新規作成", () => edit({ provider: "github", name: "", baseVersion: 0, permissions: [] }, true)));
  for (const preset of catalog.presets) {
    const article = node(document, "article"); append(section, article);
    append(article, node(document, "h3", `${presetLabel(preset)} (${preset.builtin ? "組み込み" : "カスタム"})`), node(document, "p", preset.permissions.join(", ")));
    append(article, button(document, `${preset.name} を複製`, () => edit({ provider: "github", name: "", baseVersion: 0, permissions: [...preset.permissions] }, true)));
    if (!preset.builtin) {
      append(article, button(document, `${preset.name} を更新`, () => edit({ provider: "github", name: preset.name, baseVersion: preset.version, permissions: [...preset.permissions] }, false)),
        button(document, `${preset.name} を削除`, () => edit({ provider: "github", name: preset.name, baseVersion: preset.version, permissions: [] }, false, true)));
    }
  }
  const usage = node(document, "details"); append(usage, node(document, "summary", "Permission Set の利用状況")); append(section, usage);
  let count = 0;
  for (const policy of state.policies) for (const binding of parsePolicy(policy.content).presetBindings ?? []) {
    count++; append(usage, node(document, "p", `${presetLabel(binding)} → ポリシー v${policy.version} (${policy.id}, ${policyStatus(state, policy)}) · ${binding.resource} · ${binding.effect}`));
  }
  if (count === 0) append(usage, node(document, "p", "参照なし"));
  append(section, node(document, "h3", "CLI からの変更提案"), node(document, "p", "提案は15分で期限切れになります。確認して明示的に保存するまで有効になりません。"));
  for (const [index, proposal] of catalog.proposals.entries()) {
    append(section, node(document, "p", `GitHub / ${proposal.name} · 基準 v${proposal.baseVersion} · ${proposal.permissions.length === 0 ? "削除" : proposal.permissions.join(", ")}`),
      button(document, `提案 ${index + 1} を確認`, () => edit(proposal, proposal.baseVersion === 0, proposal.permissions.length === 0)));
  }
  append(section, editor);
}
