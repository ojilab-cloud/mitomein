# 開発用 CLI

開発・運用専用の CLI は、Workload 用の `apps/cli` とは分けて配置します。移設の基準は外部サービス名ではなく用途です。利用者のログイン、申請、権限利用、Git・gh の実行、通常利用時の診断は `mitomein` に残します。用途ごとに `tools/<用途>/` を作り、それぞれを独立した Cargo パッケージとしてルートの workspace members に追加します。

ディレクトリの用途名は小文字の kebab-case、パッケージ名とバイナリ名は `mitomein-<用途>` に揃えます。一つの用途の操作は、そのバイナリのサブコマンドにします。統合 CLI や、利用先のない共通 crate は設けません。

| 配置 | バイナリ | 操作と手順 |
| --- | --- | --- |
| `tools/github-app/` | `mitomein-github-app` | GitHub App の登録、導入 URL、照会、定義の差分確認。サブコマンドは [README](github-app/README.md)、入出力は[契約](../docs/contracts/github/app-tool.html)、手順は[運用](../docs/operations/github/app-tool.html) |

GitHub App ツールは管理者による App の登録と管理用の照会を扱います。利用者の Broker ログイン、セッション照会、組織連携の代わりにはなりません。Workload 用 CLI との分担は[構成](../docs/architecture/github/index.html#admin-tool-separation)に記載しています。

GitHub App ツールは `apps/cli` の lib が提供する HTTPS Transport を利用します。依存は開発ツールから CLI lib への一方向とし、Workload 用 CLI から管理ツールには依存しません。

各パッケージは `cargo build --locked -p <パッケージ名>` でビルドします。`pnpm run check` は workspace 全体の Rust 検査と GitHub App ツールのオフライン検査を含みます。リポジトリのルートでパッケージ指定を省略した Cargo コマンドの既定対象は `apps/cli` です。ビルドと検査の手順は[開発手順](../docs/development/github/index.html)を参照してください。
