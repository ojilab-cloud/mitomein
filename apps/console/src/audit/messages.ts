export const messages = {
  title: "委譲根拠と発行履歴", loading: "履歴を取得中…", failed: "履歴を確認できませんでした。", retry: "再取得",
  original: "元の申請", decision: "当時の評価と判断", policies: "対象別の Policy と Permission Set", issuance: "発行・配信・失効結果",
  unavailable: "記録なし（未確認）", none: "該当なし", authority: "判断時点の委譲権限・承認権限の証拠は保存されていません。現在の権限や Policy から補完していません。",
  history: "当時の評価に記録された根拠です。取り消し後も、現在の Policy で再計算しません。",
  self: "Workload の自己申告（未検証）", verified: "Broker が記録した対象・実効権限", approval: "個別承認", resolution: "本人による判断",
  permitApproval: "Permit のため個別承認なし", grant: "Grant", created: "作成", revoked: "取り消し", creationActor: "作成を確定した本人の操作",
  limitation: "配信の記録は受領者による利用の証明ではありません。トークンの失効だけでは、利用先に追加された鍵やアクセス権の取り消しを意味しません。",
  recipient: "受領者の自己申告（Broker による Provider 確認ではありません）", broker: "Broker による Provider 確認",
  noGrant: "Grant は記録されていません。", noIssuance: "発行処理は記録されていません。",
};
export const outcomes = { permit: "Permit（許可）", require_approval: "Require Approval（個別承認要求）", deny: "Deny（Policy 評価による拒否）" };
export const states = { claimed: "発行処理中・結果未確認", issued: "発行確認・未配信", unknown: "発行結果不明", delivered: "配信記録あり", failed: "発行失敗" };
export const revocations = { not_requested: "失効要求の記録なし", requested: "失効要求済み・結果未確認", confirmed: "失効成功の報告あり", failed: "失効失敗", unknown: "失効結果不明" };
export const requestStates = { pending: "未解決", approved: "承認済み", rejected: "本人が拒否", expired: "期限切れ", cancelled: "取り消し" };
