# 名前付きセッションと再利用

[MVP](README.md) · [CLI の内部 API](cli.md) · [Workload の認証](../design/workload.md) · [完了条件](acceptance.md)

Mitomein CLI は、一回の起動で完結する `mitomein run` に加え、セッション名を明示して確立した鍵を保存・再利用する `mitomein login`、`mitomein run --session <name>`、`mitomein logout` を提供します。この文書では、複数回利用のコマンド仕様、保存領域の保護と同一 UID からのアクセス範囲、束縛、二つの期限と掃除、終了コード、現在の検証範囲を定めます。

## 公開コマンドと一回完結との違い

名前付きセッションを使う三つのコマンドは、一回完結の `mitomein run` と既存の 10 キー必須 JSON 設定（`RunConfig`）を共用します。`login` は承認待ちの設定値を使わず、`run --session` は `label` と `loginWaitSeconds` を使いませんが、設定形式を増やさず同じ設定ファイルを受け付けます。

| コマンド | 動作 | 保存領域とペアリング |
| --- | --- | --- |
| `mitomein login --config <path> --session <name>` | 保存領域を検査してからペアリングし、確立したセッションを `<name>` として保存する。子プロセスは起動しない | 新規鍵を生成して保存する |
| `mitomein run --config <path> --request <path> --session <name> -- <program> [args...]` | 保存済みの `<name>` を使って申請、取得、子プロセスの実行、失効報告を行う | 保存記録を読み、ペアリングとログアウトを行わない |
| `mitomein run --config <path> --request <path> -- <program> [args...]` | 従来どおりの一回完結実行。起動ごとに新しい鍵をメモリー上だけで生成して申請・実行し、終了時にログアウトする | `XDG_RUNTIME_DIR` を参照せず、保存領域を読まず書かない |
| `mitomein logout --config <path> --session <name>` | ローカルの記録を削除し、束縛が一致すれば Broker へログアウトを送る | 記録を削除してから通信する |
| `mitomein policy`・`permission-set`・`permissions list` と `--config <path> --session <name>` | [委譲設定の参照と提案](cli-presets.md)を行う。設定の確定は Console の本人操作に限る | 保存記録を使い、自動ログイン・ログアウトを行わない |

`providerRevocation` は `"not-requested"` と `"recipient"` を受け付けます。後者では子の終了後に CLI が GitHub トークンの失効を一回要求し、その結果を Broker に受領者として報告します。接続先と失敗分類は [CLI の失効仕様](cli.md#cli-による-github-トークンの失効)に従います。この設定は保存記録の束縛に含めないため、既存の保存セッションを作り直さずに切り替えられます。記録形式と必須キー数は変わりません。

Policy の CLI 条件は、本人のすべての認証済み CLI Workload セッションに適用します。CLI Session 条件はラベルや保存名でなく Workload Session ID 一つに束縛します。`policy create --cli-session self` は保存記録の実 ID を提案に使い、同じ保存名で再ログインしても新しいセッションへ引き継ぎません。Policy 自体の期限がなくてもセッションや Grant の期限は延びません。

セッション名 `<name>` は既定値を持たず、`--session` で一回だけ指定します。許可する文字は `[a-z0-9][a-z0-9-]{0,31}`（1〜32 文字）に限り、空文字列や `--` で始まる値は拒否します。`login` と `logout` は `--request` と `--` 以降を受け付けません。

`--session` を指定しない一回完結の `mitomein run` は、引数解析後の分岐で `XDG_RUNTIME_DIR` を参照する処理に入らないため、環境変数の有無や状態に影響されません。同じ名前や別名の記録が保存領域にあっても読み書きせず、既存ファイルのバイト列、inode、更新時刻を変えません。

## 保存領域と同一 UID からのアクセス範囲

名前付きセッションの保存先は Linux の `$XDG_RUNTIME_DIR/mitomein` のみに限定し、代替の保存先やフォールバックは持ちません。CLI は実行時、`.` や `..` を含まない絶対パスの `XDG_RUNTIME_DIR` からシンボリックリンクを辿らずにディレクトリを開き、実効 UID 所有かつ権限 `0700` であることを検証したうえで、`mitomein`（`0700`）を作成・確認します。

記録ファイル `<name>` と排他ロック用ファイル `.<name>.lock` は、実効 UID 所有、権限 `0600`、リンク数 1 の通常ファイルに限定します。シンボリックリンク、ハードリンク、他者所有、緩い権限を検出した場合は通信前に終了コード `2` で失敗し、権限の自動修復は行いません。

記録の中身は上限 4 KiB のバイナリ形式（magic `MTMS`、形式版 `1`、32 バイトの seed、有効期限、公開鍵の Thumbprint、Workload Session ID、Human Session ID、`brokerOrigin`、トラストアンカーの SHA-256）です。CLI は seed を `Zeroizing` 領域に保持し、`Debug` 出力やエラー値に含めません。また、`run --session` が起動する子プロセスの環境には `GH_TOKEN` だけを設定し、記録パスや seed を示す環境変数は追加しません。

ただし、`0600` のファイルは同じ UID で動くすべてのプロセスから読み取れます。これには、`run --session` で起動する任意の子プロセス（およびその子孫）や、同じアカウントで実行される別プログラムも含まれます。名前ごとの `flock` ロックも協調する CLI プロセス間の競合を防ぐ手段にすぎず、同 UID の他プロセスを隔離しません。

一回完結の `mitomein run` は seed を保存ファイルに書きません。名前付きセッションでは期限切れまたは Broker での失効まで、同じ UID のプロセスが記録から seed を読み取り、Human の追加操作なしに事前承認（Permit）範囲の申請とトークン取得を実行できる可能性があります。ローカルの記録を消しても、すでにコピーされた鍵は Broker での失効確認または期限到達まで使える可能性があります。この制約と運用上限の受け入れは Human が判断します。

## オリジンと信頼の起点の束縛

保存記録には `login` 時の `brokerOrigin` の文字列と、`trustAnchorsFile` から読み込んだ PEM バイト列全体の SHA-256 ハッシュを書き留めます。ファイルパスではなく PEM の内容そのものを比較するため、同じパスで別の CA 証明書へ差し替えられた場合も不一致を検出できます。

`run --session`、委譲設定の参照・提案、`logout` は実行時の `--config` から同じ二つの値を計算し、記録と完全一致するか確認します。送信先オリジンと TLS 信頼の起点の正は常に `--config` 側であり、保存記録の値を接続先として採用することはありません。

束縛が一致しない場合、`run --session` は HTTPS 初期化や通信を行わず終了コード `2` で停止します。`logout` は利用者が指定名の記録を消したい意図を優先してローカルの記録を削除し、Broker へは送らず終了コード `4` を返します。`login` による上書き時も、束縛が一致しない旧記録の鍵を現在の設定先 Broker へ送ってログアウトしようとはせず、そのまま破棄します。なお、CA 証明書を更新した後は再 `login` が必要になります。

## 二つの期限とアクセス時の掃除

名前付きセッションでは、確立前のペアリング手続きの期限と、確立後に保存するセッションの期限を区別します。

ログイン時の Console では、本人が有効期間を 1〜24 の整数時間から選びます。初期選択は毎回 6 時間で、前回の選択を保存しません。Broker が返す運用上限を超える選択肢は無効にし、上限が 6 時間未満の場合は本人が有効な短い期間を選び直します。承認 API の `sessionHours` は省略可能ですが、指定する場合は数値の整数に限り、範囲外や運用上限外は承認前に 400 で拒否します。

明示選択した時間は承認時に保存し、CLI が確立する時点から CLI Human Session と Workload Session の両方に適用します。承認後に既定値や上限を変えても、その承認の期間は変わりません。競合する承認は一つだけ確定します。

旧 Console のように `sessionHours` を省略した要求は、従来の二つの有効期間設定をそのまま使い、承認時に固定します。移行前に承認済みの手続きは従来どおり確立時の設定を使います。CLI の要求・保存形式、既存セッション、通常の Console ログイン、Grant と GitHub トークンの期限は変更しません。[運用設定](deploy.md#3-vars-と-secrets-の準備)では既定と明示選択の上限を別に指定します。

- **ペアリング手続きの期限**: `POST /v1/cli-logins` が返す確認手続きの期限（設計上 10 分）であり、`mitomein login` 開始時に `Open: <URL>`、`Code: <XXXX-XXXX>` に続けて `Expires: <Unix 秒>` として標準エラーへ出力されます。別端末の Console で承認が完了するまでの期限（および `loginWaitSeconds` による待機上限）に関わります。
- **保存セッションの期限**: セッション確立応答または応答喪失回復時の `GET /v1/session` が返す `expiresAt`（Broker 側の Workload Session と CLI Human Session のうち早い方の期限）です。`mitomein login` は保存成功時に `Session <name> stored. Expires: <Unix 秒>` を出力するため、成功した `login` の標準エラーには 2 種類の `Expires:` が現れます。`run --session` は終了時に `Session <name> remains until <Unix 秒>` を標準エラーへ出力します。

CLI は自分の時計で `now >= expiresAt` となった記録を使いません。Broker との時計のずれを補正する仕組みは持たず、CLI の時計が進んでいれば早めに再 `login` を求めるだけになり、遅れていれば Broker が 401 を返します。

期限切れ記録を一括で掃除する常駐プロセスや定期タイマーは設けません。記録が消える契機は、その名前に触れるコマンドの実行時（アクセス時の掃除）か、OS による `$XDG_RUNTIME_DIR` の削除（ログアウト・再起動）に限られます。`run --session` でローカルの期限切れや Broker からの `SessionRejected`（401）・`SessionMismatch`（Thumbprint 不一致）を検知したときは、排他ロックを取ったうえで、読み取った時点のファイル実体（デバイス・inode・バイト列）が変わっていない場合だけ削除します。これにより、確認中に並行した `login` が書いた新しい記録を誤って消しません。破損や形式版違いの記録は `run --session` では自動削除せず終了コード `3` とし、`logout` で削除します。

## 処理の流れとログアウト失敗時の扱い

`mitomein login` はまず設定・トラストアンカー・保存領域（ロック取得と既存読取の事前検査）を確認し、不備があればペアリングを始めず終了コード `2` で終わります。ペアリング確立後は排他ロック下で旧記録を読み、一時ファイルへの `0600` 書き込み、`fsync`、`rename`、ディレクトリ同期で原子的に置き換えます。書き込みや同期に失敗した場合は、自分が書いた新記録（同じ Thumbprint のもの）だけを条件付き削除し、新セッションのログアウトを一回試みて終了コード `3` を返します。置き換えに成功し、束縛の一致する旧記録があれば旧鍵でログアウトを一回試みますが、旧セッションのログアウトに失敗しても新記録は維持して終了コード `0` を返し、旧セッションが期限まで残り得る旨を標準エラーに出します。

`mitomein run --session` はロックを取らずに記録を読みます（`rename` による原子置き換えのため、読み手は旧または新の全体だけを得ます）。通信前の検査では、保存領域の不備、不在、破損・形式版違い、束縛不一致、期限切れによる削除、期限切れ記録の削除失敗を別々の診断文で示します。診断文には検証済みのセッション名だけを含め、パスや seed は含めません。不在なら `mitomein login --session <name>`、破損なら `mitomein logout --session <name>` 後の再ログインを案内します。記録が使える状態ならその鍵で申請・承認待ち・取得・子プロセス実行・失効報告を行い、ログアウトは送りません。Broker から `401`（`SessionRejected`）または Thumbprint 不一致（`SessionMismatch`）を受けた場合は条件付き削除を試み、`Session rejected. Log in again with an explicit session name.` を標準エラーへ出力します。

`mitomein logout` は排他ロック下で記録を読み取ってローカルから削除した後にロックを外し、記録が有効かつ束縛一致の場合だけ Broker へ `POST /v1/session/logout` を一回試みます。通信失敗、応答喪失（再送の 401 だけでは前回の取り消し確認としない）、記録破損、束縛不一致のいずれで確認できなくてもローカルの記録は復元せず、終了コード `4` と `Session <name> removed. Broker logout confirmed: false. Broker session may remain until expiry.` を返します。記録がもともと存在しない場合は通信せず、`No stored session <name>.` と終了コード `3` を返します。

## 終了コード

| コマンド | `0` | `2` | `3` | `4` | その他 |
| --- | --- | --- | --- | --- | --- |
| `mitomein login` | 確立と保存に成功（旧セッションのログアウト成否を問わない） | 使用法・設定・保存領域の不備（通信前） | ペアリング失敗、または確立後の保存失敗 | — | — |
| `mitomein run --session` | — | 使用法・設定・保存領域・束縛不一致（通信前） | 使える記録がない（不在・破損・期限切れ。掃除に失敗した場合は `2`） | 既存どおり（セッション照会失敗・拒否・取得失敗など） | 子の終了コード（シグナル時は `128 + シグナル番号`）、起動・待機失敗は `5` |
| `mitomein logout` | ローカル削除と Broker のログアウト確認に成功 | 使用法・設定・保存領域の不備（何も消さない） | 記録が存在しない（通信なし） | ローカルは削除したが Broker でのログアウトを確認できない | — |
| `mitomein policy`・`permission-set`・`permissions list` | 参照または提案の受け付けに成功。適用済みではない | 使用法・設定・保存領域・束縛不一致 | 使える保存セッションがない、または Broker がセッションを拒否した | 参照・提案に失敗した | — |

ログイン失敗時は、名前付き `login` と一回完結の `run` で同じ固定文を使います。拒否・ロック・期限切れの 401 は `Login was denied, locked, or expired.`、待機上限は `Login was not approved within the wait limit.`、未送信・応答喪失・503 は `Broker could not be reached.`、その他は `Login failed.` と表示します。Broker が区別しない拒否理由を推測せず、内部エラーの Debug 表現は出力しません。診断文の変更によって終了コードは変わりません。

## 時間選択のローカル検証

Broker の `cli-login.test.ts` は、1・6・24 時間の両セッション実期限、承認後の設定変更、旧要求の既定期間、不正な時間と上限超過の拒否、承認の競合と保存値の不変性を検査します。Console の `request-pages.test.tsx` は初期値 6 時間、選択値の送信、運用上限と非表示・フォーカス変化時の保持を検査します。

Console をビルドした後の `node apps/console/test/browser-cli-hours.mjs` は、Chrome と合成 API で、毎回の初期値 6 時間、キーボード操作、1・6・24 時間の承認、上限が 3 時間でも本人が 3 時間へ選び直せることを確認します。このブラウザ検査は実 Broker への接続や本番での期限を検証しません。

## 実装と検証の現在地

2026-12-14（UTC）に、対象コミット `573d3bd35f60f57195d4d489aeaac7773cc7ed45` で `cargo test --offline --locked -p mitomein` と `pnpm run test:cli:session`（`scripts/check-cli-session.mjs`）を実行しました。環境は Linux x64、Node.js `24.24.0`、pnpm `11.25.0`、Rust `1.94.0`（Miniflare `5.20261019.2-beta`、workerd `1.20261019.1`）です。

`cargo test --offline --locked -p mitomein` では `apps/cli/tests/command.rs`（8 件）を含む単体・結合テストが通過しました。`pnpm run test:cli:session` では、`fixtures/tls/` の試験用 CA とループバック HTTPS 中継、ローカル workerd/D1、メモリー内の偽 OP と偽 GitHub を使い、ビルドした実バイナリで次の 12 の筋書きを確認しました。

1. 単独の `mitomein login` が `0700`/`0600` で記録を保存し、Grant や発行を起こさず Human/Workload Session 各 1 件だけを作成すること、ならびにペアリング期限と保存セッション期限が一致しないこと。
2. 連続した 2 回の `run --session` が新規ペアリングやログアウトを行わず同じ Workload Session を再利用し、`remains until` を出力すること。
3. 並行して起動した 2 本の `run --session` が同じ記録から 2 件の発行を受けること。
4. `--session` なしの一回完結 `mitomein run` が自身のセッションだけをログアウトし、既存記録のバイト列、更新時刻、inode を変えないこと。
5. PEM 内容または `brokerOrigin` の不一致で通信前に終了コード `2` になること。
6. 記録権限 `0644` と `XDG_RUNTIME_DIR` 未設定で通信前かつペアリング前に終了コード `2` になること。
7. 同名での再 `login` により鍵が更新され、旧 CLI Human Session の取り消しが確認されること。
8. `mitomein logout` でローカル削除とリモート取り消しが行われ、直後の `run --session` が通信せず終了コード `3` になること。
9. Broker 側の時計だけを進めた期限切れで実行を止め（終了コード `4`）、記録を削除すること。
10. 通常 `login` で元の `expiresAt` を Broker の記録と照合した後、合成したローカル記録の期限欄だけを過去の時刻へ書き換え、CLI 側の時計による期限切れ拒否（通信なし、終了コード `3`、記録削除）を確認すること（Broker 側の期限切れは筋書き 9 で独立に確認しています）。
11. Console での拒否時に終了コード `3` となり、記録も Workload Session も残らないこと。
12. 確認対象の全 D1 アプリケーション表、記録以外の全ファイル、両ストリームに seed・トークン・確認コード（ペアリング時の `Code:` 行を除く）が残らず、CLI 要求に Cookie が付かないこと。

この記録は当時の試験専用 TLS と合成サービスによるオフライン検査です。現在の本番エントリーポイントにはペアリングと署名付き経路が接続され、有効期間の選択も実装済みですが、この記録だけでは配備先の設定や実サービスの検証完了を示しません。[MVP の完了条件](acceptance.md)と配備先の検証記録は別に確認します。

## 別セッションへの非継承のローカル検証

`pnpm run test:cli:session` は既存の 12 シナリオに加え、`scripts/check-cli-session-identity.mjs` を実行します。実 CLI と Broker/workerd、ローカル D1 を使い、OP、GitHub、TLS だけを合成します。全 CLI 向けの初期 Policy を取り消し、Console API で特定の Session ID だけを許可してから比較します。

- 最初のセッションは発行でき、同じ保存名で再ログインした新しい鍵・ID では旧 Session 限定 Policy が有効なままでも Deny になり、子プロセスは起動せず、Grant と発行は増えません。
- 本人が全 CLI 向け Policy を別途確定すると、新セッションは同じ申請で発行できます。
- 置き換え前にコピーした合成の旧鍵で署名しても、ログアウト済みのセッションは Broker が拒否します。全 CLI 向け Policy があっても新規発行は増えません。
- 新セッションを Console API で指定して失効した後も、新規発行と子プロセスの起動を拒否します。秘密の非出力・非保存も既存のハーネスで検査します。

この検査はセッション間の委譲非継承と発行停止の証拠であり、実 GitHub のトークン失効、端末の隔離、再認証による自動継続の証拠ではありません。実行環境と対象コミットは[開発環境と検証](engineering.md#cli-session-の同一性と委譲非継承)に記録します。
