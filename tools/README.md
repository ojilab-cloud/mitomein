# 開発用 CLI

開発・運用専用の CLI は、Workload 用の `apps/cli` とは分けて配置します。移設の基準は外部サービス名ではなく用途です。利用者のログイン、申請、権限利用、Git・gh の実行、通常利用時の診断は `mitomein` に残します。用途ごとに `tools/<用途>/` を作り、それぞれを独立した Cargo パッケージとしてルートの workspace members に追加します。

ディレクトリの用途名は小文字の kebab-case、パッケージ名とバイナリ名は `mitomein-<用途>` に揃えます。一つの用途の操作は、そのバイナリのサブコマンドにします。統合 CLI や、利用先のない共通 crate は設けません。

| 配置 | バイナリ | 操作と手順 |
| --- | --- | --- |
| `tools/github-app/` | `mitomein-github-app` | `create`・`install-url`・`status`。[GitHub App の登録と接続確認](../docs/mvp/github-app-manifest.md) |

GitHub App ツールの `create` は管理者の App 登録、`install-url` は管理者向けの導入 URL の発行、`status` は stdin で受けた App 秘密鍵による App と installation の管理用照会です。利用者の Broker ログイン、セッション照会、組織連携の代わりにはなりません。

GitHub App ツールは `apps/cli` の lib が提供する HTTPS Transport を利用します。依存は開発ツールから CLI lib への一方向とし、Workload 用 CLI から管理ツールには依存しません。

各パッケージは `cargo build --locked -p <パッケージ名>` でビルドします。`pnpm run check` は workspace 全体の Rust 検査と GitHub App ツールのオフライン検査を含みます。リポジトリのルートでパッケージ指定を省略した Cargo コマンドの既定対象は `apps/cli` です。
