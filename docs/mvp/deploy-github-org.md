# GitHub 組織連携だけの配布

[MVP](README.md) · [デプロイ手順](deploy.md) · [App 登録](github-app-registration.md) · [Webhook と Queue](github-webhook.md)

`github-org` は Console ログインと GitHub 本人連携に、組織の連携・解除、Installation の検出と Queue 同期を加える配布モードです。署名、CLI ペアリング、申請・発行の設定は、ビルド環境にあっても取り込みません。既存の 4 モードの宣言は変更しません。

## Human が決める前提

本番への反映はこのモードの実装とは別の作業です。Human は App 秘密鍵の受領者、対象の Cloudflare アカウントと Store、Queue 名、Webhook Secret の生成者と有効化時期、App の公開範囲と最初にインストールする組織を決めます。秘密鍵を受け取る Worker は App JWT を作れるため、発行経路が閉じていることだけで秘密の受領者を承認済みとは扱いません。

[通常のデプロイ手順](deploy.md)に従い、対象 D1 に 0009 までのマイグレーションが適用済みであること、採用済み HTTPS 経路、Console ログインと本人連携の前提を確認します。未適用なら、Human が適用時期と復旧点を認めてから進めます。

## ビルドと成果物

`github-link` の全環境変数に、必須の `GITHUB_APP_SLUG` と `MITOMEIN_GITHUB_EVENTS_QUEUE` を加えます。Store ID も必須です。一つでも空、未設定、前後の空白付きならビルドは失敗します。秘密の値は渡しません。

1. `pnpm run check` を成功させ、上記の非秘密変数を渡して `pnpm --filter @mitomein/broker exec cf build --mode github-org` を実行します。
2. `pnpm run check:deploy --mode github-org` と `pnpm --filter @mitomein/broker exec cf deploy --prebuilt --dry-run --no-provision --mode github-org` を実行します。ローカル検査には合成値だけを使います。
3. `apps/broker/.cloudflare/output/v0/config.json` の accountId と mode、`workers/default/worker.config.json` の次の宣言を確認し、成果物と対象 SHA を反映担当へ渡します。

| 宣言 | 期待する内容 |
| --- | --- |
| text vars | Console 用 7 個、`GITHUB_APP_CLIENT_ID`、`GITHUB_APP_SLUG` の計 9 個 |
| Secrets Store | OIDC、GitHub Client secret、App 秘密鍵、Webhook Secret の計 4 個。値は含まない |
| D1 と同期 | `DB`、同名 Queue の producer・consumer、5 分ごとの cron |
| 含めない設定 | `SIGNATURE_*`、CLI の 3 有効期間、承認期間・Grant 期間・発行上限、公開 HTTP 経路 |
| 別の入口 | workers.dev と preview は無効 |

通常モードの再ビルドや `pnpm run check` は成果物を上書きします。反映前にモードと宣言を再確認します。

## 反映と確認

反映担当は Human の承認後にだけ、次を行います。秘密の登録と Queue の作成はビルドでは行いません。

1. [Webhook 手順](github-webhook.md)に従って承認済み Queue を作り、App 秘密鍵と Webhook Secret を Store に `workers` scope で登録します。OIDC と GitHub Client secret も必要です。
2. 検証済み成果物を `apps/broker` から `pnpm exec cf deploy --prebuilt --no-provision --mode github-org` で反映します。Queue が存在しない場合や名前が一致しない場合は配布を止め、旧版を維持します。
3. [App 登録手順](github-app-registration.md#3-console-の本人連携と組織連携)の Callback URL と Setup URL を確認し、Webhook を有効にします。承認済み組織に App をインストールし、検出後に Console で連携と解除を確認します。
4. CLI ペアリングの 4 経路と、申請・Credential 取得などの署名付き経路が 503 のままであることを確認します。CLI ログイン開始元の IP と国の保存も開始しません。
5. 実行環境、対象 SHA、反映した版、連携・Webhook・Queue・cron の結果と未確認範囲を記録します。秘密、トークン、Cookie は残しません。

検出は App JWT による GET だけを使い、Installation Access Token は発行しません。Webhook が無効でも cron が全件同期します。検出表は観測値であり、組織連携や委譲権限を自動で作りません。

## 失敗と切り戻し

Store の秘密が欠落・不正なら該当設定群を無効にし、対応する経路は 503 を返します。不正な秘密鍵では cron の同期が失敗しますが、その前の期限切れ・nonce の掃除とは区別します。GitHub 障害時の Queue の個別再試行と欠落の回復は [Webhook 手順](github-webhook.md#受信と再試行)に従います。

`github-link` の検証済み成果物を再反映すると、Webhook と Installation 同期が止まり、組織の連携・解除は 503 に戻ります。D1 の検出済み観測と明示的な連携は残ります。切り戻しは連携の解除でも、秘密の削除でもありません。スキーマと現設定の互換性を確認し、Human が認めた範囲で実施します。

## ローカル検査の範囲

配布設定テストでは 5 モードの宣言、必須値の拒否、秘密値の不使用、`github-org` の CLI・発行設定の除外を確認します。workerd では合成 Store 値と偽 GitHub だけを使い、組織連携の認証への到達、CLI・発行の 503、署名済み Webhook の 202、Queue から D1 への同期と失敗時の再試行を確認します。実 OAuth、実 GitHub の配送、リモート資源と権限、秘密の登録・反映は別途検証が必要です。

2026-12-20 に基点 `22bfc008023051f6b52bb4b9f41723344a63b668` へ本変更を加え、Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf 1.0.0-beta.21 で検査しました。関連 4 ファイルの 362 テストと `pnpm run check` が成功しました。5 モードすべての build、`check:deploy`、`--no-provision` 付き prebuilt dry run が合成値だけで成功し、text vars は順に 7、12、8、9、17 個、Store 宣言は 1、1、2、4、4 個でした。指定 Node.js 24.24.0 と実環境は未確認です。
