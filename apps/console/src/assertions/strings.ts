import type { Refusal } from "./api.js";
import type { ApplicationState, Rule } from "./model.js";

export const messages = {
  group: "Assertion",
  policies: "Assertion の委譲規則", pending: "Assertion の承認待ち", history: "Assertion の申請と判断の履歴", review: "Assertion の申請の確認",
  loading: "取得中…", failed: "最新の状態を確認できません。", refresh: "再取得", next: "次のページ", details: "詳細",
  saved: "記録しました。", uncertain: "結果を確認できません。再取得して状態を確認してください。自動再送はしません。",
  noPolicies: "委譲規則はありません。", noApplications: "該当する申請はありません。",
  create: "委譲規則を作成", confirm: "作成して承認", invalid: "入力を確認してください。個別承認が必要な権限、または必要かどうかを確認できない権限は Permit にできません。",
  createGithub: "GitHub の読み取り規則を作成", githubInvalid: "入力を確認してください。規則は作成していません。",
  installation: "GitHub の組織連携", installationsFailed: "GitHub の組織連携を取得できません。", noInstallations: "有効な組織連携がありません。「外部連携」で組織を連携してください。",
  accountId: "組織 ID", githubBindingId: "連携 ID", repositoryId: "リポジトリの数値 ID",
  repositoryHelp: "名前ではなく、GitHub API（GET /repos/{owner}/{repo}）が返す id を入力します。この画面では、ID に対応するリポジトリの名前も、選んだ組織のリポジトリかどうかも確認しません。",
  preview: "作成する規則", previewPending: "組織連携、リポジトリの数値 ID、CLI セッションを正しく指定すると、作成する規則を表示します。",
  reach: "許可する範囲", githubReach: "選んだ CLI セッションが、この ID のリポジトリ一つについて Contents と Metadata の読み取りを申請できます。書き込み、ほかのリポジトリ、ほかの CLI セッションは対象外です。",
  approval: "個別承認", githubApproval: "規則を作成しただけでは発行されません。申請ごとに「Assertion の承認待ち」での承認が必要です。",
  tokenLife: "GitHub トークンの期限", githubTokenLife: "発行から 1 時間で、短くできません。早期失効は試みるだけで、成功は保証しません。規則や承認を撤回しても、発行済みのトークンは期限まで使える可能性があります。",
  separate: "既存の GitHub ポリシーとの関係", githubSeparate: "「ポリシー」と「Permission Sets」による許可とは別の規則です。既存の許可は変更せず、この規則を撤回しても取り消されません。",
  condition: "委譲先の条件", cli: "CLI（全セッション）", cliSession: "CLI Session", session: "CLI セッション", sessionsFailed: "CLI セッションの候補を取得できません。",
  rule: "ルール", validUntil: "規則の期限", expiryInput: "有効期限（任意）", never: "期限なし", add: "追加", remove: "削除",
  audience: "提示先（Audience）", permission: "権限", rprv: "Resource Provider", resource: "対象", operation: "操作",
  applied: "適用条件", conditionType: "適用条件の種類", conditionValue: "適用条件の値", none: "なし",
  active: "有効", expired: "期限切れ", withdrawn: "撤回済み", id: "ID", policyId: "規則の ID",
  confirmedAt: "確定", decidedAt: "判断", withdrawnAt: "撤回",
  withdrawPolicy: "委譲規則を撤回", withdrawApproval: "個別承認を撤回", commit: "撤回を確定", cancel: "キャンセル", effect: "撤回の効果",
  policyEffect: "この規則に依存するすべての申請で、新しい Assertion の発行が止まります。元に戻せません。",
  approvalEffect: "この承認に依存する新しい Assertion の発行が止まります。元の委譲規則は残ります。元に戻せません。",
  exposure: "撤回後も残るもの",
  exposureDetail: "引き渡し済みの Assertion は、満了か検証者の受理期限の早い方まで使えます。払い出し済みの認証情報は、Provider が定める期限か、Provider が確認した失効まで使えます。",
  verified: "Broker が確認した主体", principal: "申請者・委譲先（Workload）", delegator: "委譲者（Delegator）", method: "認証方式", bindingId: "登録 ID", keyThumbprint: "提示鍵の指紋",
  requested: "申請された権限と根拠", basis: "根拠の委譲規則", noBasis: "受付時に、この権限を支える規則はありませんでした",
  limits: "承認の範囲と期限", scope: "承認の対象", thisApplicationOnly: "この申請だけ（別の申請には、同じ内容でも改めて承認が必要）",
  receivedAt: "受付時刻", expiresAt: "申請の期限",
  declared: "Workload の自己申告（未検証）", intent: "作業の目的", noIntent: "申告なし", applicationId: "申請者が付けた ID",
  trail: "判断の記録", identifiers: "識別情報", reviewHash: "表示内容のハッシュ", approve: "この申請を承認", reject: "拒否",
} as const;
export const rules: Record<Rule, string> = { Permit: "Permit（事前承認）", ApprovalRequest: "ApprovalRequest（申請ごとに承認）" };
export const states: Record<ApplicationState, string> = {
  pending: "承認待ち", approved: "承認済み", rejected: "拒否済み", withdrawn: "承認を撤回済み", expired: "期限切れ", not_awaiting_decision: "個別承認の対象外",
};
export const refusals: Record<Refusal, string> = {
  already_decided: "この申請は既に判断されています。今回の操作は記録していません。",
  not_awaiting_decision: "この申請は承認待ちではありません。今回の操作は記録していません。",
  basis_changed: "根拠の規則または登録が有効でないため、承認を記録していません。拒否は記録できます。",
  not_approved: "承認済みの申請ではないため、撤回を記録していません。",
  already_withdrawn: "既に撤回されています。今回の操作は記録していません。",
  inactive_registration: "登録が有効でないため、今回の操作は記録していません。",
  review_changed: "表示内容が現在の申請と一致しないため、判断を記録していません。",
};
const locale = document.documentElement.lang || "ja";
const date = new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "long" });
/** The applicant chooses the expiry, which may lie beyond what a Date can express. */
export const time = (seconds: number | null): string => seconds === null ? messages.never
  : seconds > 8640000000000 ? `Unix ${seconds}` : date.format(seconds * 1000);
export const formatAct = (sessionId: string, at: number): string => `${time(at)} / Console session: ${sessionId}`;
export const formatRow = (label: string, row: number): string => `${label} ${row}`;
