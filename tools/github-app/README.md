# mitomein-github-app

`mitomein-github-app` は、GitHub App 自体の設定・管理を直接扱う開発・運用専用 CLI です。利用者のログイン、権限申請・行使、Git・gh の実行と通常利用時の診断は、Workload 用の `mitomein` の責務です。このツールで Broker のログインや組織連携を成立させることはできません。

この README はパッケージの局所的な説明です。入出力、終了コード、失敗時の状態は[ツールの契約](../../docs/contracts/github/app-tool.html)、操作の順序と復旧は[運用手順](../../docs/operations/github/app-tool.html)が正本です。

## 提供する操作

| サブコマンド | 契約 | 手順 |
| --- | --- | --- |
| `create` | [動作](../../docs/contracts/github/app-tool.html#create)、[出力](../../docs/contracts/github/app-tool.html#create-output)、[失敗時の状態](../../docs/contracts/github/app-tool.html#create-failure) | [作成](../../docs/operations/github/app-tool.html#create-over-ssh)、[受領](../../docs/operations/github/app-tool.html#receive-output)、[復旧](../../docs/operations/github/app-tool.html#recovery) |
| `install-url` | [導入 URL](../../docs/contracts/github/app-tool.html#install-url) | [インストールと照会](../../docs/operations/github/app-tool.html#install-and-status) |
| `status` | [読み取り専用の照会](../../docs/contracts/github/app-tool.html#status) | 同上 |
| `plan`・`apply`・`approval` | [比較の範囲](../../docs/contracts/github/app-tool.html#admin-comparison)、[出力](../../docs/contracts/github/app-tool.html#admin-output)、[待機](../../docs/contracts/github/app-tool.html#admin-wait)、[終了コード](../../docs/contracts/github/app-tool.html#admin-exit-codes) | [定義の変更と承認](../../docs/operations/github/app-tool.html#definition-change) |

引数と既定値は [`src/command.rs`](src/command.rs)、manifest の受理条件は [`src/github_app/manifest.rs`](src/github_app/manifest.rs)、出力の構成は [`src/github_app/output.rs`](src/github_app/output.rs) と [`src/github_app/admin.rs`](src/github_app/admin.rs) が定義します。

登録の所有者、公開範囲、要求権限、秘密の受領者と実行時期は [Human が決めます](../../docs/operations/github/index.html#human-decisions)。このツールは秘密の保存先に依存せず、1Password や Secrets Store への登録、一時ファイルへの保存を自動実行しません。

## 組織連携用の Members 読み取り設定

Console の組織連携を行う運用構成で `members: read` を追加する手順と根拠は、[Members の読み取り設定](../../docs/operations/github/linking.html#members-read)と[本番運用の報告](../../docs/evidence/github/members-read.md)にまとめています。本番運用の報告と、このツール自身の実環境検証は区別します。

## 対象外

Webhook URL・secret の更新、秘密の保存、Installation Access Token の発行、Broker の権限設定・組織連携は行いません。対象と対象外は[契約の範囲](../../docs/contracts/github/app-tool.html#scope)、実環境で未確認の事項は[検証](../../docs/verification/github/index.html#app-tool-unverified)に記載しています。

## ビルドと検査

`cargo build --locked -p mitomein-github-app` でビルドし、`cargo run --locked -p mitomein-github-app -- --help` で使用法を確認できます。`cargo test --locked -p mitomein-github-app` は合成入力を使った Rust の試験、`pnpm run test:github-app-tool` は実バイナリと合成 GitHub による[オフライン検査](../../docs/verification/github/index.html#app-tool-offline)です。どちらも実環境の変更や実資格情報を必要としません。

配置・命名と依存方向の共通方針は [開発用 CLI](../README.md)に記載しています。
