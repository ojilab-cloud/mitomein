# Console の発行・判断履歴

[Console](console.md) · [監査の完了条件](../mvp/acceptance.md#監査と再現性)

## 表示の入口

トークン詳細の「委譲根拠と発行履歴」から、元の申請、当時の評価、個別承認、Grant、対象別の Policy と Permission Set、発行・配信・失効結果を順に開けます。個別承認の申請詳細にも同じ表示を設けます。ナビゲーションの項目は増やしません。

有効なトークン一覧とは別に、トークン画面の「過去の発行・判断の履歴」から期限切れの発行、Policy 評価による Deny、評価失敗、本人による拒否も確認できます。一覧は申請の作成日時と ID の降順で 100 件ずつ取得します。詳細は開いたときだけ読み取ります。

## 読み取り API

| GET のパス | 応答 |
| --- | --- |
| /v1/console/audit | rows と next。各行は申請 ID、作成時刻、Decision の status と outcome、発行処理の件数。next は次ページの before クエリーに渡す |
| /v1/console/requests/:id/audit | 指定申請の監査詳細。発行のない拒否や評価失敗も含む |
| /v1/console/tokens/:id/audit | 指定発行の元の申請を起点とする同じ監査詳細 |

詳細は request、decision、policies、approval、resolution、grant、issuances、authorityEvidence を返します。policies には各 Policy が支えた具体的な権限、不変の集合、作成を確定した本人の操作、取り消しの記録を含めます。作成操作の記録がない古いデータは null のまま返します。

有効な Console Cookie とインスタンスに登録した本人を確認し、その本人の CLI セッションに属する申請だけを読み取ります。元の CLI セッションや Policy の期限切れ・取り消しは、履歴の閲覧を妨げません。別人や未登録・複数登録の状態では認証を拒否します。本人の申請に属さない ID と存在しない ID は区別せず 404 とします。

すべての応答とエラーは no-store です。未ログインは 401、異なるオリジンは 403、不正なクエリーは 400、保存内容の不整合や依存障害は 503 とします。これらの GET は申請の期限切れを含めて状態を書き換えません。

## 当時の根拠と未確認の区別

履歴の参照関係は既存の AuditStore が所有します。Console 用 API は本人の所有範囲を指定して同じ読み取りモデルを利用し、公開項目だけを投影します。Policy は decision_policies の不変の参照から取得し、現在の Policy 一覧や評価器で根拠を差し替えません。詳細の参照関係は一つの SELECT で取得し、Policy の件数に比例する追加クエリーを発行しません。申請内容のハッシュ照合だけは、不変の本文を別に読み取って行います。

配信の記録は、受領者が利用できたことの証明ではありません。発行処理中、発行結果不明、未配信、引き渡し保留、失効要求中、失効結果不明を成功と表示しません。受領者の失効報告と Broker による Provider 確認を分けて表示します。Grant やセッションの終了だけから、発行済みトークンが失効したとは推定しません。

既存の保存層には、判断時点の委譲権限・承認権限の証拠がありません。この API は authorityEvidence を not_recorded とし、画面にも未記録と明示します。現在の権限や Policy の作成操作でこの欠落を補完しません。したがって、当時の権限の証拠まで遡る MVP の完了条件は、この画面の追加だけでは完了しません。証拠の保存契約と保存層の拡張は別途必要です。

トークン本体、鍵、Cookie、認証ヘッダー、申請の submission、acquisition ID、自由形式の authority reference は公開しません。応答の型、対象 ID、状態の組み合わせを Console でも検証し、不正な応答を空の履歴として扱いません。

## ローカル検証

関連する Broker のテストは console-overview.test.ts と audit.test.ts、Console は audit.test.tsx、activity.test.tsx、request-pages.test.tsx です。AuditStore の検査は node:sqlite とローカル D1 の両方で行います。

Console を pnpm --filter @mitomein/console run build でビルドした後、pnpm exec node scripts/check-console-audit.mjs で実 Chrome、ビルド済み Console、本物の Broker、ローカル workerd/D1 を接続します。Chrome は CHROME_BIN またはインストール済みの Chrome を使います。外向き通信を拒否し、本人と Cookie、権限、発行結果は合成データだけを用います。

検証対象は、複数 Policy の当時の権限、作成者と取り消し操作、取り消し後の履歴、現在の別 Policy が混ざらないこと、期限切れの発行、評価失敗と Deny と本人による拒否の区別、未確認の発行・失効、Cookie のない閲覧拒否です。幅 1280 px と 390 px でキーボードによる開閉と横方向のはみ出しを確認し、target/console-audit-browser にスクリーンショットを保存します。

実 Google Workspace・GitHub での認証や発行・失効、リモート D1、スマートフォン実機、支援技術を用いた WCAG 適合は、このローカル検証の対象外です。
