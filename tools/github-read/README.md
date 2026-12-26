# 明示的な GitHub 読み取り起動

`mitomein-read` は、一つのリポジトリの読み取りを名前付き Mitomein セッションから申請する、手動起動専用の Python 3 スクリプトです。標準ライブラリだけを使い、Python 3.9 以降、インストール済みの `mitomein`、`gh`、Git を前提とします。既存の Git や `gh` を置き換えず、デーモン、グローバル設定、PATH の変更も行いません。

## 設定と起動形式

起動形式は `tools/github-read/mitomein-read [--config-dir DIR] --repo OWNER/NAME -- gh api ENDPOINT [OPTIONS]`、または末尾を `git ls-remote [OPTIONS] [URL] [HEAD]`、`git clone [OPTIONS] [URL] [DESTINATION]` としたものです。URL の省略時は、`--repo` から GitHub の HTTPS URL を作ります。明示した URL は、そのリポジトリの HTTPS URL と一致する必要があります。

設定ディレクトリの既定値は `~/.config/mitomein` です。利用者が次の二つのファイルを用意します。このスクリプトは既存の CLI 設定の内容を読みません。

| ファイル | 内容 |
| --- | --- |
| `ojilab.json` | インストール済み CLI が読む既存の接続設定です。 |
| `repositories.json` | 下表の五つのキーだけを持つ JSON オブジェクトです。 |

| キー | 型と意味 |
| --- | --- |
| `owner` | GitHub の所有者名を表す文字列です。`--repo` の所有者と完全一致させます。 |
| `organizationId` | 正の整数の GitHub Organization ID です。 |
| `installationId` | 正の整数の GitHub App Installation ID です。 |
| `repositories` | リポジトリ名をキー、正の整数の Repository ID を値とするオブジェクトです。 |
| `session` | 既にログイン済みの名前付き CLI セッション名です。 |

名前と ID の対応は利用者が管理します。スクリプトによる探索、個人認証への切り替え、自動ログインは行いません。Broker が ID と実効権限を検証する責務は変わりません。`XDG_RUNTIME_DIR` など CLI のセッション保存先を決める環境は、`mitomein` にそのまま渡します。

毎回、選択した Repository ID 一つに `metadata: read` と `contents: read`、`grantDurationSeconds: 120` を指定して申請し、`mitomein run --config … --request … --session … -- …` を実行します。拒否や取得失敗時は Git / `gh` を起動しません。

## 対応する読み取り

| コマンド | 許可する引数 |
| --- | --- |
| `gh api` | `repos/OWNER/NAME` とその配下のエンドポイントです。メソッドは GET、ホストは `github.com` に固定します。`--paginate` と `--jq` に対応します。 |
| `git ls-remote` | `--heads`、`--tags`、`--refs`、`--symref`、`--exit-code` に対応します。参照先を指定する場合は `HEAD` のみ受け付けます。 |
| `git clone` | `--depth N`、`--branch NAME`、`--single-branch` に対応します。保存先は未作成のパスに限り、省略時は起動元ディレクトリ直下のリポジトリ名を使います。 |

`gh api repos/OWNER/NAME/readme --jq .path` は、README のパスを取得する引数形式です。`--jq` はフィールド選択と配列の反復だけに限定し、関数、環境変数の参照、任意の式を受け付けません。エンドポイントにはクエリーを指定できますが、パーセントエンコードや相対パスの移動は受け付けません。

`gh auth`、任意ヘッダー、書き込みメソッド、GraphQL、拡張、`gh repo`、Git の設定上書き、Fetch / Pull / Push、SSH、Submodule の再帰取得には対応しません。既存チェックアウトのローカル Git 設定を安全に解釈する機能を持たせないため、既存リポジトリの更新は対象外です。

## 認証の分離と限界

Git / `gh` は一時 HOME と空の `GH_CONFIG_DIR`、許可した環境変数だけで実行します。親のトークン、Proxy、トレース、Git 設定環境変数、SSH Agent、セッション保存先は引き継ぎません。Git はシステム・グローバル設定と既存チェックアウトの外で動き、ヘルパーを空にしてから専用ヘルパーだけを設定します。Hooks と Clone のテンプレートも無効にします。

専用ヘルパーは HTTPS、`github.com`、選択したリポジトリのパスを確認してから、隔離環境内の `gh auth git-credential` に問い合わせます。別ホスト、別リポジトリ、重複フィールドを拒否し、保存・削除操作は何もせず終了します。Git のリダイレクトと対話入力を無効にし、別の認証経路には切り替えません。トークンは子の環境と Git の資格情報用パイプだけで渡し、引数、URL、設定ファイルには書きません。

この分離はサンドボックスではありません。インストール済み実行ファイル、スクリプト、PATH と設定を管理する利用者を信頼します。同一 UID のプロセスによる環境やセッション鍵の読み取り、取得したデータの持ち出し、ローカルファイルへの書き込みは防ぎません。Clone は実際にファイルを作成します。生成されたチェックアウトで通常の Git を実行しても、この起動時の分離は引き継がれません。

120 秒は申請する Grant の期間であり、GitHub トークン自体の期限を 120 秒に変更するものではありません。終了時の失効要求と確認は既存 CLI の責務です。失効に失敗した場合は GitHub の期限まで利用できる可能性があります。長時間の実行を強制終了したり、更新用の権限を自動申請したりはしません。

## オフライン検証

テストは `python3 -m unittest discover -s tools/github-read -v`、構文・インデントの検査は `python3 -m py_compile tools/github-read/mitomein-read tools/github-read/test_launcher.py` と `python3 -m tabnanny tools/github-read` で実行できます。偽のローカル実行ファイルと合成トークンだけを使い、個人設定、実セッション、秘密、ネットワークは使用しません。

検証範囲は、申請の限定、環境の分離、ヘルパーの宛先制限、危険な引数の拒否、終了コードの伝播です。インストール済み `gh 2.92.0` では、隔離環境でヘルプと HTTP 要求前の引数個数検査を使い、生成するオプションの構文を確認しました。実 Broker による許可、GitHub の発行・読み取り・失効、実 Git の HTTPS 通信は別途検証が必要です。
