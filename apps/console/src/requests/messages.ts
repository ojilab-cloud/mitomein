export const messages = {
  review: "申請の確認",
  subjects: "Broker が確認した主体", workload: "申請者・委譲先（Workload）", delegator: "委譲者（Delegator）", recipient: "認証情報の受領者",
  scope: "Broker が確認した対象・実効権限", installation: "GitHub Installation ID", organization: "Organization ID", repositories: "Repository IDs",
  impacts: "操作の影響", impact: "影響",
  limits: "期限と発行条件", approvalScope: "承認の対象", thisRequestOnly: "この申請だけ（別の申請には、同じ内容でも改めて承認が必要）",
  approvalExpiry: "承認期限", grantExpiry: "認証情報を取得できる期間の上限（Grant 期限）",
  tokenLifetime: "取得後のトークン自体の最長有効期間", maxIssuances: "発行回数の上限",
  revocationLimit: "失効の限界", revocationLimitDetail: "発行済みトークンの早期失効保証なし・利用先の鍵やアクセス権は残存し得る",
  declared: "Workload の自己申告（未検証）", intent: "作業の目的", environment: "実行環境",
  capabilities: "対象別の権限", identifiers: "識別情報", approve: "この申請を承認", reject: "拒否",
} as const;
export const formatProviderLifetime = (seconds: number) => `${seconds} 秒（Provider の上限）`;
export const formatResolvedAt = (at: string) => `判断・終了日時: ${at}`;
export const formatRequestId = (id: string) => `申請 ID: ${id}`;
export const formatContentHash = (hash: string) => `表示内容のハッシュ: ${hash}`;
