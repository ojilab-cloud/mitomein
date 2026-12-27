# Git HTTPS と gh を名前付きセッションで使う

Linux の Bash または明示的な CLI 呼び出しから、GitHub.com のコマンドごとに一つのリポジトリの権限を申請します。委譲の可否は既存の Broker が決めます。Git のグローバル設定や gh のログイン情報は変更しません。

## 有効化と解除

1. 信頼できる Git、gh、mitomein の実行ファイルを PATH に置きます。個人のホームを参照しないため、ユーザー設定を必要とするバージョン管理ツールの shim ではなく実体を指定します。
2. [接続設定](cli.md)の `providerRevocation` を `recipient` にし、[名前付きセッション](cli-session.md)でログインします。接続設定の絶対パスを環境変数 `MITOMEIN_CONFIG` に設定してください。
3. 同じディレクトリの `repositories.json` に、`owner`（所有者名）、`organizationId`、`installationId`、`repositories`（リポジトリ名から Repository ID への対応）、`session`（セッション名）を指定します。各 ID は正の整数です。対応関係は利用者が確認します。旧ランチャーの登録ファイルを引き継げます。
4. 専用の Bash で `mitomein shell` の出力を確認し、現在のシェルに読み込みます。既存の同名の関数やエイリアスのないシェルを使ってください。解除するときはそのシェルを終了するか、`unset -f git gh` で両関数を取り除きます。セッションの終了は別操作です。

関数を読み込んだシェルから直接呼ぶ下表のコマンドだけが対象です。別のプロセス、絶対パス、Git エイリアスや他のサブコマンドによる通信を制限する仕組みではありません。他のホストには関数を読み込んでいないシェルを使います。

## 非対話スクリプトから使う

非対話の Bash でも、同じプロセスで `mitomein shell` の出力を読み込んでから対応する Git・gh を直接呼べます。シェルの起動設定や Git・gh の永続設定は変更しません。別の Bash やエージェントが起動するシェルには関数を引き継がないため、呼び出す側のスクリプトで明示的に有効化します。

関数を使わず、Git のサブコマンドの前に `mitomein github git`、gh のサブコマンドの前に `mitomein github gh` を指定する方法もあります。どちらも上記の接続設定・登録ファイルと保存済みの名前付きセッションが必要です。スクリプトには `MITOMEIN_CONFIG` と、そのセッションを保存した `XDG_RUNTIME_DIR` を渡します。トークンを渡したり、失敗時に素の Git・gh で再試行したりする必要はありません。

セッションと Permit が有効なら、端末や標準入力なしで実行できます。子の標準出力・標準エラーと終了コードは維持し、CLI の申請・失効結果は標準エラーに追加します。個別承認が必要なら `approvalWaitSeconds` の範囲で本人の判断を待ちます。無人処理を待たせない場合は0を指定すると、子を起動せず終了します。期限切れでは自動ログインせず、本人が再ペアリングするまで止まります。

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

## ローカルの回帰検査

`pnpm run test:cli:git` は、既存の認証選択検査に加え、実 CLI・合成 Broker と起動検出用の Git/gh で通常 adapter の成功と拒否を検査します。非対話 Bash の有効化と直接 CLI、各操作の申請権限、子の非TTY出力・終了コード、承認・拒否とセッション再利用を確認します。実 Git の credential コマンドで生成された helper を呼び、対象一致、別パス拒否、保存・削除要求の無視も検査します。

通常 adapter の検査は Linux の Docker を使い、ローカルと CI で同じ方法で実行します。ホストで CLI をビルドし、digest 固定の Node.js 24.24.0 イメージへ試験に必要なプロジェクト部分と実バイナリだけを読み取り専用でマウントします。ホストのホーム、認証情報、Docker socket、Rust toolchain は渡しません。ホストと同じ非 root の UID/GID、全 capability の削除、権限昇格禁止、読み取り専用 root filesystem と一時領域を指定します。`--network none` で固定の GitHub 失効先を含む外部通信を遮断し、内部でも非 root・権限昇格禁止・capability とループバック以外の不在を確認します。Docker が利用できない場合はスキップせず失敗します。失効は失敗として Broker に報告され、確認済みにはなりません。実 GitHub の API・Git 転送、TTYの対話、成功した失効後の再使用拒否はこの検査に含みません。
