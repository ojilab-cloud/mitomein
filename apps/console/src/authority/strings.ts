export const messages = {
  details: "詳細", review: "確認する", proposals: "提案", proposal: "提案を確認", accept: "提案を承認",
  revokeEffect: "このポリシーを根拠とする新たな委譲証明の発行が止まります。発行済みの証明やトークンは、取り消し後も期限まで使える場合があります。",
  providerLimit: "Permit は事前承認です。GitHub 連携が対応していない対象や操作、本人の権限を確認できない申請には、トークンを発行しません。",
  policies: "ポリシー", sets: "Permission Sets", createPolicy: "ポリシーを作成", createSet: "Permission Set を作成",
  clone: "複製", revoke: "取り消す", retire: "廃止する", refresh: "再取得", name: "名前", description: "説明",
  set: "Permission Set", condition: "条件", cli: "CLI", allCli: "CLI（全セッション）", cliSession: "CLI Session",
  session: "CLI セッション", rule: "ルール", expiry: "有効期限（任意）",
  resource: "リソース", operation: "操作", selectOperation: "操作を選択", add: "権限を追加", remove: "削除",
  saveSet: "Permission Set を保存", approvePolicy: "作成して承認", templates: "テンプレート", template: "テンプレートを適用",
  never: "期限なし", active: "有効", expired: "期限切れ", revoked: "取り消し済み", retired: "廃止済み",
  loading: "取得中…", failed: "取得できませんでした", invalid: "入力を確認してください。", saved: "保存しました。",
  conflict: "競合しました。最新の状態を確認してください。", unknown: "送信結果が不明です。再取得してください。自動再送はしません。",
  discoveryFailed: "権限の候補を取得できません。", installationsFailed: "外部連携の候補を取得できません。",
  duplicate: "同じ権限は追加できません。", empty: "権限を1件以上追加してください。", mandatory: "このセットは Permit にできません。",
  broadHelp: "対象：現在・将来の全リポジトリ", revokeHelp: "この操作は元に戻せません。", confirm: "確定する", cancel: "キャンセル",
  id: "ID", sessionId: "セッション ID", sessionLabel: "表示名（未検証）", created: "作成日時", expires: "有効期限", permissions: "権限",
  noSets: "Permission Set がありません。", noPolicies: "ポリシーがありません。", sessionMissing: "有効なセッションなし",
  readTemplate: "読み取り", developerTemplate: "developer（通常の開発）", target: "対象",
  noPermissions: "利用可能な権限の候補がありません。", unknownSet: "セットなし", policyRevoke: "ポリシーの取り消し",
  setRetire: "Permission Set の廃止", policyCreate: "ポリシーの作成・承認", setCreate: "Permission Set の作成",
} as const;
const locale = document.documentElement.lang || "ja";
const date = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "long" });
const count = new Intl.NumberFormat(locale);
export function time(value: number | null): string { return value === null ? messages.never : date.format(value * 1000); }
export function number(value: number): string { return count.format(value); }
