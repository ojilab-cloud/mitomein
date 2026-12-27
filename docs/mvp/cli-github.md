# Git HTTPS と gh を名前付きセッションで使う

Linux の対話シェルで GitHub.com を操作する人が、コマンドごとに一つのリポジトリの権限を申請します。委譲の可否は既存の Broker が決めます。Git のグローバル設定や gh のログイン情報は変更しません。

## 有効化と解除

1. 信頼できる Git、gh、mitomein の実行ファイルを PATH に置きます。個人のホームを参照しないため、ユーザー設定を必要とするバージョン管理ツールの shim ではなく実体を指定します。
2. [接続設定](cli.md)の `providerRevocation` を `recipient` にし、[名前付きセッション](cli-session.md)でログインします。接続設定の絶対パスを環境変数 `MITOMEIN_CONFIG` に設定してください。
3. 同じディレクトリの `repositories.json` に、`owner`（所有者名）、`organizationId`、`installationId`、`repositories`（リポジトリ名から Repository ID への対応）、`session`（セッション名）を指定します。各 ID は正の整数です。対応関係は利用者が確認します。旧ランチャーの登録ファイルを引き継げます。
4. 専用の Bash で `mitomein shell` の出力を確認し、現在のシェルに読み込みます。既存の同名の関数やエイリアスのないシェルを使ってください。解除するときはそのシェルを終了するか、`unset -f git gh` で両関数を取り除きます。セッションの終了は別操作です。

関数を読み込んだシェルから直接呼ぶ下表のコマンドだけが対象です。別のプロセス、絶対パス、Git エイリアスや他のサブコマンドによる通信を制限する仕組みではありません。他のホストには関数を読み込んでいないシェルを使います。

## 申請する範囲

全操作で `metadata: read` を申請します。Grant の申請期間は 120 秒です。個別承認が必要なときは、標準エラーに表示した URL から本人が判断します。拒否、期限切れ、通信失敗時は別の認証でやり直しません。

| 操作 | 対象と追加の権限 |
| --- | --- |
| git clone、ls-remote | GitHub.com の HTTPS URL。Contents 読み取り |
| git fetch、pull | origin の単一の HTTPS URL。Contents 読み取り |
| git push | origin の単一の送信先。Contents 書き込み |
| gh issue list | Issues 読み取り |
| gh pr create | 送信済みの同一リポジトリのブランチを `--head` で指定。Pull requests 書き込み |
| gh pr merge | PR 番号を指定。Pull requests 読み取り、Contents 書き込み |
| gh api | `repos/OWNER/NAME` 以下の GET に限定。リポジトリ本体、issues、pulls、branches、commits にそれぞれ必要な読み取りのみ |

Git はサブコマンドを先頭に置きます。引数なしの fetch、pull、push は origin を指定します。gh の issue と pr は `-R` または `--repo` で対象を指定し、省略時は origin を使います。対応しないオプション、gh 拡張、任意の API は拒否します。

Git 2.34.1 では `credential.useHttpPath` を有効にしても、helper の get に届くのは HTTPS のプロトコル、ホスト、パスだけでした。clone、fetch、pull、push と Workflow を変更する push で同じです。このため起動時に操作を区別し、helper は対象の照合と引き渡しだけを担います。Workflow 書き込みは自動追加しません。必要なら明示的な申請を使います。

## 信頼する範囲

実行ファイル、ローカルリポジトリとその設定、同じ UID のプロセスを信頼できる環境で使います。個人の設定とトークンを継承せず、Git の helper 一覧を実行時に置き換え、保存要求を無視します。Git フック、サブモジュールの再帰処理、自動リダイレクトは無効です。これらが必須のプロジェクトには使えません。

受領者は起動した Git または gh とその子孫です。個々の API 操作やブランチをトークン自体で制限するものではありません。子の終了後に [CLI がトークンの失効を要求し、結果を報告](cli.md#cli-による-github-トークンの失効)します。強制終了や失効失敗時は GitHub 側の期限まで利用できる可能性があり、Grant の期限とは一致しません。
