# mitomein-github-app

`mitomein-github-app` は、GitHub App 自体の設定・管理を直接扱う開発・運用専用 CLI です。利用者のログイン、権限申請・行使、Git・gh の実行と通常利用時の診断は、Workload 用の `mitomein` の責務です。このツールで Broker のログインや組織連携を成立させることはできません。

## 現在提供する操作

| サブコマンド | 対象と動作 |
| --- | --- |
| `create` | Human が承認した manifest をブラウザで送り、新しい App の登録結果と資格情報を stdout JSON で返す |
| `install-url` | App のインストール画面の URL を JSON で返す。通信・秘密・インストール操作は行わない |
| `status` | stdin の App 秘密鍵で JWT を署名し、App と指定組織の installation を読み取り専用で照会する。Installation Access Token は発行しない |
| `plan` | manifest の宣言、App 定義、指定組織が承認済みの installation の二層の差分を返す |
| `apply` | App 所有者に Permissions & events 画面を案内し、API で定義の一致を確認するまで待つ。組織の承認は成功条件に含めない |
| `approval` | App 定義の一致を前提に、組織 owner に承認画面を案内し、API で installation の一致を確認するまで待つ |

登録の所有者、公開範囲、要求権限、秘密の受領者と実行時期は Human が決めます。秘密の保存先には依存せず、1Password や Secrets Store への登録、一時ファイルへの保存を自動実行しません。具体的な入力、SSH 転送、出力、拒否・失敗時の扱いは [GitHub App の登録手順](../../docs/mvp/github-app-manifest.md)に従います。

## 定義の差分、適用、承認確認

`plan`・`apply`・`approval` には `--org <導入先組織>` と `--manifest <宣言ファイル>` を指定し、作成結果 JSON または PEM を stdin に渡します。PEM の場合は `--client-id` が必要です。端末 stdin は拒否します。`--trust-anchors` と試験用の `--github-api-origin` は `status` と共通です。`apply`・`approval` は `--wait-seconds` を受け付け、既定値は 900 秒です。

宣言の `default_permissions` と `default_events` だけを比較します。権限名・値は省略せず比較し、GitHub が付加する `metadata: read` も宣言側に明示します。イベントは集合として比較します。名前、公開範囲、callback、Webhook 設定などは比較・適用せず、JSON の `notCompared` に示します。

stdout は秘密を含まない単一行 JSON です。`registration.diff` は宣言と App 定義、`installation.diff` は宣言と承認済み状態の差分です。権限ごとの `desired`・`actual` は片側にない場合に null、イベントは `add`・`remove` で表します。installation がなければ null です。`installation.pending` は差分の有無であり、GitHub が承認要求を受け付けたことや Broker の組織連携の成立を示しません。

要求権限・イベントの変更と追加権限の承認には公式の書き込み API がないため、Human がブラウザで操作します。このツールは画面操作を自動化せず、案内を stderr に出し、GET による再照合だけで成功を判断します。App 所有者と導入先組織は別に扱います。App 設定画面のパスは実環境では未確認の補助情報として示し、公開 App ページも併記します。承認画面には API が返す URL を使い、アカウント名と installation ID を含む GitHub の所定の URL と完全一致するものだけを案内します。

`apply` は App 定義が一致すれば終了し、組織側に差分があれば承認 URL と `pending: true` を返します。続く `approval` は組織 owner の承認後に installation の一致を確認します。App 定義が違う場合や未インストールの場合は待たずに終了し、それぞれ `apply` またはインストール画面を案内します。権限の削除・縮小を含む差分には即時反映の警告を出し、変更するかどうかは Human が判断します。

待機中は照会ごとに JWT を作り直します。照会周期は 5 秒で、期限は単調時計で測ります。一時的な通信失敗・サービス利用不可は既存の GET 再試行後も期限まで再照会し、401 や不正応答では直ちに失敗します。待機期限は進行中の HTTPS 要求を中断するものではなく、要求タイムアウトと既存の再試行時間が追加される場合があります。期限切れでは最後の差分を返し、最後の照会が失敗した場合は `observationFresh: false` として、過去の一致を成功とは扱いません。

新しい三コマンドの終了コードは、0 が対象状態の一致、2 が入力・使用法エラー、3 が API 失敗、4 が未到達（`plan` の差分、前提未成立、待機期限切れ）、5 が stdout の書き込み・flush 失敗です。既存の `create`・`install-url`・`status` の入出力・終了コードは変更しません。

## 組織連携用の Members 読み取り設定

Console の組織連携を行う運用構成では、Human の承認を得て manifest の `default_permissions` に `members: read` を含めます。[Manifest 例](../../docs/mvp/github-app-manifest.md#1-読み取り構成の-manifest)と[登録・組織連携手順](../../docs/mvp/github-app-registration.md#3-console-の本人連携と組織連携)に従い、既存の権限・イベントも宣言に残して、意図しない削除・縮小がないか確認します。

1. `plan` で App 定義の差分と Installation の承認済み状態の差分を確認します。
2. `apply` の案内に従い、App 所有者が Permissions & events で Organization permissions → Members を Read-only に設定します。App 定義の一致は導入先組織の承認完了を意味しません。
3. `approval` の案内に従い、導入先組織の owner が追加権限を承認します。Installation の一致を確認してから Console の検出を待ち、本人連携済みの admin が組織の「連携」で新たに GitHub 認可を行います。ツールの成功だけでは Broker の組織連携は成立しません。

本番では `members: read` がない状態で対象組織を検出できず、追加承認後に admin による連携が成功したと報告されています。これは運用上の設定根拠であり、GitHub API 一般でこの権限が必須であることや、上記三コマンドの実環境での成功を示すものではありません。組織が表示されない場合は、二層の権限と Webhook・同期の状態を確認します。権限の一致と admin membership の確認を混同しません。

## 対象外

Webhook URL・secret の更新、秘密の保存、Installation Access Token の発行、Broker の権限設定・組織連携は行いません。App の作成や URL の取得だけでは、組織へのインストールや Mitomein の組織連携は成立しません。このツールを通した実環境の設定画面パス、保存直後の API 反映、組織承認後の反映と Console 組織連携の一連の動作は未検証です。上記の本番運用の報告と、ツール自身の実環境検証は区別します。

## ビルドと検査

`cargo build --locked -p mitomein-github-app` でビルドし、`cargo run --locked -p mitomein-github-app -- --help` で使用法を確認できます。`cargo test --locked -p mitomein-github-app` は合成入力を使った Rust の試験、`pnpm run test:github-app-tool` は実バイナリと合成 GitHub によるオフライン検査です。どちらも実環境の変更や実資格情報を必要としません。

配置・命名と依存方向の共通方針は [開発用 CLI](../README.md)に記載しています。
