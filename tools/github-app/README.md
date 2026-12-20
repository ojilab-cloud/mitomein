# mitomein-github-app

`mitomein-github-app` は、GitHub App 自体の設定・管理を直接扱う開発・運用専用 CLI です。利用者のログイン、権限申請・行使、Git・gh の実行と通常利用時の診断は、Workload 用の `mitomein` の責務です。このツールで Broker のログインや組織連携を成立させることはできません。

## 現在提供する操作

| サブコマンド | 対象と動作 |
| --- | --- |
| `create` | Human が承認した manifest をブラウザで送り、新しい App の登録結果と資格情報を stdout JSON で返す |
| `install-url` | App のインストール画面の URL を JSON で返す。通信・秘密・インストール操作は行わない |
| `status` | stdin の App 秘密鍵で JWT を署名し、App と指定組織の installation を読み取り専用で照会する。Installation Access Token は発行しない |

登録の所有者、公開範囲、要求権限、秘密の受領者と実行時期は Human が決めます。秘密の保存先には依存せず、1Password や Secrets Store への登録、一時ファイルへの保存を自動実行しません。具体的な入力、SSH 転送、出力、拒否・失敗時の扱いは [GitHub App の登録手順](../../docs/mvp/github-app-manifest.md)に従います。

## 対象外

既存 App の設定差分の計算・適用、追加権限の承認待ち、Webhook 設定の更新は未実装です。`plan`・`apply`・`approval` サブコマンドは提供しません。App の作成や URL の取得だけでは、組織へのインストールや Mitomein の組織連携は成立しません。

## ビルドと検査

`cargo build --locked -p mitomein-github-app` でビルドし、`cargo run --locked -p mitomein-github-app -- --help` で使用法を確認できます。`cargo test --locked -p mitomein-github-app` は合成入力を使った Rust の試験、`pnpm run test:github-app-tool` は実バイナリと合成 GitHub によるオフライン検査です。どちらも実環境の変更や実資格情報を必要としません。

配置・命名と依存方向の共通方針は [開発用 CLI](../README.md)に記載しています。
