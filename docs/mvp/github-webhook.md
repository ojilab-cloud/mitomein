# GitHub Installation の Webhook と Queue

[MVP](README.md) · [デプロイ手順](deploy.md) · [GitHub App の登録](github-app-registration.md)

Webhook は Installation の検出を早めるために使います。受信や Queue の処理は `github_installations` の観測値だけを更新し、Human の紐付け、委譲権限、Policy を作成・解除しません。認可は従来の実時間の対象確認を使います。

## 配布する資源

`github-org` と `github-issuance` モードが、次の Webhook・Queue 用の宣言を追加します。他のモードには Queue と Webhook 用の秘密を追加しません。CLI・申請・発行を含めない構成は[組織連携だけの配布](deploy-github-org.md)、発行も含む全設定は[デプロイ手順](deploy.md#github-の申請発行設定も配布するモード)で確認します。

| 設定 | 内容 |
| --- | --- |
| `MITOMEIN_GITHUB_EVENTS_QUEUE` | ビルド環境から渡す、承認済み Queue の名前（非秘密） |
| `GITHUB_EVENTS` | 同じ名前の Queue への producer バインディング |
| Queue trigger | 同じ Worker の consumer。最大バッチ 10 件、最大再試行 5 回、DLQ なし |
| `GITHUB_WEBHOOK_SECRET_STORE` | `MITOMEIN_SECRETS_STORE_ID` の `MITOMEIN_GITHUB_WEBHOOK_SECRET` を参照 |

反映担当は Human が対象と時期を認めた後、`pnpm exec cf queues create --queue-name <承認された名前>` で Queue を準備し、その名前を `MITOMEIN_GITHUB_EVENTS_QUEUE` に設定します。Queue の自動作成には任せません。秘密は[Secrets Store の登録手順](deploy.md#3-vars-と-secrets-の準備)に従って `workers` scope で登録します。値はビルド環境に渡しません。旧 Worker secret の同名値は使いません。

採用モードのビルドと `pnpm run check:deploy --mode <github-org または github-issuance>` の後、producer と consumer の Queue 名の一致、再試行回数、DLQ がないこと、4 個の Secrets Store 宣言（OIDC、GitHub Client secret、App 秘密鍵、Webhook Secret）、既存 cron を成果物で確認します。実配布は検証済み成果物と `--no-provision` を使います。

## GitHub App 側の設定

Human が次の設定を行います。この設定は公開 HTTP 経路を作らないため、先に採用済みの Worker 経路で受信できることを確認します。

1. Webhook を有効にし、URL を `<PUBLIC_ORIGIN>/v1/github/webhook`、Content type を JSON にします。
2. Secrets Store と同じ Webhook Secret を設定し、SSL 検証は有効のままにします。
3. 追加のイベント購読は不要です。複数 org へインストールする場合の App の公開範囲は Human が決めます。

Setup URL への復帰や戻り先の `installation_id` は連携の根拠として信頼しません。Console の本人連携と組織の連携・解除は[App 登録手順](github-app-registration.md#3-console-の本人連携と組織連携)に従います。

## 受信と再試行

受信は `POST /v1/github/webhook` の公開経路で、Console セッションや CLI 署名を要求しません。生の本文を Web Crypto の HMAC-SHA256 検証に渡し、検証後だけ JSON を解析します。本文、秘密、認証ヘッダーを Queue、D1、ログへ保存しません。

| 状態 | HTTP 応答 |
| --- | --- |
| 秘密または Queue の欠落、Queue 送信失敗 | 503 |
| 宣言された長さまたは実際の本文が 1 MiB 超 | 413 |
| 署名の欠落、形式不正、不一致 | 401 |
| 署名済みの対象外イベント（ping を含む） | 204 |
| 対象イベントの JSON 不正、正の安全な整数でない Installation ID | 400 |
| Queue への送信成功 | 202 |

対象イベントは `installation`、`installation_repositories`、`installation_target` です。Queue には版、Installation ID、配送 ID、イベント名、action だけを送り、任意メタデータの配送 ID と action は各 128 文字以内に制限します。

consumer は配送ごとに App JWT で固定の GitHub API の `GET /app/installations/{id}` を呼び、リダイレクトに従いません。200 の現在値を条件付き UPSERT し、404 なら既存観測の `removed_at` を設定して ack します。重複や逆順の配送でも本文の差分は適用しません。タイムアウト、429、5xx、設定・保存失敗などでは、該当メッセージだけを 60 秒後の再試行にします。

再試行上限後はメッセージを破棄します。GitHub は失敗した Webhook を自動再送しないため、欠落や 1 MiB 超の配送は既存の 5 分ごとの全件同期で回復します。全件同期自体が失敗した場合は次回成功まで古い観測が残りますが、認可根拠には使いません。

## ローカル検証と未確認範囲

`apps/broker/test/github-webhook.test.ts` で GitHub 文書の HMAC ベクター、拒否応答、重複・逆順、404、障害時の個別 retry を確認します。Miniflare/workerd の実 Queue producer・consumer とローカル D1 を通した検査では、合成 Secrets Store 値と偽の GitHub 応答だけを使います。

実 GitHub の配送と応答時間、実 Queue の再試行・上限到達、実アカウントでの資源作成・権限・配布は、このローカル検査の範囲外です。Human が認めた実環境で対象 SHA と結果を記録します。
