# 開発手順

## ローカルでの準備

Git、[mise](https://mise.jdx.dev/)、rustup、Docker を用意します。

1. リポジトリのルートで [mise.toml](mise.toml) のツールと実行内容を確認し、信頼できる場合に `mise trust`、続いて `mise install` を実行します。
2. [Node.js の指定版](.node-version)を用意し、[package.json](package.json) の `packageManager` に指定した pnpm を Corepack で有効にします。Rust は [rust-toolchain.toml](rust-toolchain.toml) の指定に従います。
3. `pnpm install --frozen-lockfile --ignore-scripts` と `cargo fetch --locked` を実行します。

ツールの取得と HTML 検査の初回実行にはネットワーク接続が必要です。共通検査に Google Workspace、GitHub App、Cloudflare の秘密情報は不要です。Docker を使う検査の条件と、ローカルでの起動方法は[開発環境とローカルでの確認](docs/development/workspace/index.html)にあります。

## 共通検査

変更前と提出前に `mise run check` を実行します。[CI](.github/workflows/ci.yml) も同じコマンドを使います。失敗した場合は、表示されたファイルと指摘箇所を確認します。個別に実行する方法は次のとおりです。

| 対象 | コマンド | 確認できること |
| --- | --- | --- |
| 文書全体 | `mise run docs` | Markdown と HTML の両方の検査 |
| Markdown | `mise run markdown` | 文書の構造、ローカルのリンク先と見出しへの参照 |
| 仕様の HTML | `mise run html` | HTML の解析エラー、[項目の構造と状態](docs/README.md#項目の作成と参照)、ローカルファイルと HTML の参照先 ID、分野の入口と `crates/`・`packages/` の README の有無 |
| 採用済みの項目 | `mise run accepted` | `accepted` の項目の参照先と表題の一覧 |
| GitHub Actions | `mise run workflows` | ワークフローの構文、式、ジョブの依存関係 |
| 製品 | `pnpm run check` | [package.json](package.json) の `check` が束ねる依存境界、型、テスト、CLI、ビルドの検査 |

HTML のリンク検査は `docs/` 以下の HTML にある `a` 要素から、リポジトリ内のファイルと `docs/` 内の HTML の ID を確認します。参照先が要件に合うか、承認が有効かは確認できません。外部サイトの到達性、権限の設定、実際のサービスの挙動もこの検査では分かりません。

[委譲の発行モデル](docs/contracts/delegation/issuance/index.html)の Lean による再検証は共通検査に含めず、[専用のワークフロー](.github/workflows/formal.yml)で実行します。

### 検査を追加・変更する

変更前に、守るべき条件とその確かめ方を決めます。テストを追加・維持する前に、[テストで得る保証と復旧時間](docs/verification/testing/index.html#test-value-and-recovery-time)を確認します。

1. 必要なツールを [mise.toml](mise.toml) に、依存関係をリポジトリ内の定義ファイルに記録し、準備手順を更新します。
2. ローカルと CI で安全に自動実行できる検査は `mise run check` に組み込みます。CI にも必要な準備を加えます。
3. 新しい作業環境で準備手順から共通検査までを実行し、CI のログでも対象の検査が実行されたことを確認します。
4. 振る舞いの検査を追加・変更したら、隔離した環境でその条件を破る変更を加え、意図した理由で検査が失敗することを確かめます。

専用の環境や権限、本人の操作が必要な検査は共通検査から分け、[検証方法](docs/verification/index.html)に実行条件と判定基準を記します。実行した結果は、対象のコミット、環境、未確認の範囲とともに[観測記録](docs/evidence/README.md)に残します。秘密やトークン本体は記録しません。共通検査に合格しても、未実施の検査は確認済みとしません。

## 変更を提案する

[設計思想](docs/philosophy/README.md)に照らし、変更の理由と、変更後に成立すべき条件を整理します。[文書の索引](docs/README.md)から変更対象の定義を確認し、現在の設計に必要な理由と、今回の変更を選んだ理由を区別して記録します。

Pull Request には、利用者にとって何が変わるか、どの結果をどう確認したか、確認できなかった範囲を書きます。実行時間や課金などの条件が変わる場合は、運用者への影響を明記します。レビューでは、変更前に成立していた契約と、変更後の利用者の操作を照合します。

権限の上限、承認条件、信頼の起点、秘密の受領者、失効保証を変える提案は、[Human の判断](AGENTS.md#判断の範囲)を得てから採用済みにします。
