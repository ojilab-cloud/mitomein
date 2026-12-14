# CLI の内部 API とオフライン検査

[MVP](README.md) · [開発環境と検証](engineering.md) · [完了条件](acceptance.md)

公開コマンドはヘルプとバージョン表示だけです。以下の API はライブラリから利用でき、差し替え可能な通信境界でペアリングによるログイン開始・待機から申請・実行・失効報告までを接続しています。公開コマンドの `mitomein login`、seed の永続保持、本番用の HTTPS Transport、Broker 本番入口への配線は未接続です。

## ローカル実行 API

`apps/cli/src/exec.rs` は取得に成功した場合だけ子を起動し、子の `GH_TOKEN` に取得値を設定します。既存の `GH_TOKEN`、`GITHUB_TOKEN` と両 Enterprise 用トークン変数は引き継ぎません。CLI 自身の環境、親シェル、永続的なログイン情報は変更しません。

正常終了、非ゼロ終了、シグナルによる子の終了を検知した後と、起動に失敗した場合に、失効アダプターを一回呼びます。プロセスの結果と失効結果（確認済み・失敗・不明）は別々に返します。ネットワーク処理や既定の取得先はありません。

`cargo test --locked -p mitomein` は合成トークンで取得失敗時の起動阻止、環境の分離、終了と失効の結果を確認します。環境とシグナルのテストは Unix 向けです。実装はトークンやアダプターの応答本文を出力しませんが、子自身による秘密の出力や子孫への継承は防ぎません。親プロセスの強制終了、アダプターの panic、子孫プロセスの終了管理と実際の失効確認は、この API の検証範囲外です。

## Broker プロトコル

`apps/cli/src/broker/` は、セッション照会・ログアウト、申請作成・照会・取り消し、Grant 照会、Credential 取得、失効結果の報告を提供します。通信、時刻、nonce 用の乱数を trait で受け取り、本番 Transport は提供しません。Broker の HTTPS オリジンと署名の有効期間は必須で、既定値はありません。

送信先は検証済みオリジンと固定パス、43 文字の base64url ID の連結だけで作ります。オリジンのパス、末尾の `/`、資格情報、クエリー、フラグメント、正規化で変わる表記は拒否します。セッション照会の Human・セッション ID は Broker の不透明な文字列として扱い、経路 ID の制約は適用しません。

申請は構築時に Broker と同じキー、型、安全な正整数、UTF-16 単位の文字数、リポジトリの非空・重複なし、権限値を検証します。構築後の本文は変更できません。各送信には 16 バイトの乱数から作る nonce と指定の有効期間を付け、SessionKey の hedged モードで署名します。POST は本文の Content-Digest を含み、取り消しには空オブジェクトを送ります。

`BrokerClient::logout()` は署名付きの `POST /v1/session/logout` に空オブジェクトを送り、200 の `humanSessionId` だけを受け取ります。Broker は署名元 Workload Session の CLI Human Session を本人の操作として取り消します。同じ Human の別の CLI Human Session と Console Session は取り消しません。ログアウト後は同じ鍵での照会・申請・取得と二回目のログアウトが 401 になります。公開コマンドには接続していません。

## ペアリングログイン API

`apps/cli/src/broker/login.rs` の `LoginClient` は、別端末のブラウザと組み合わせるペアリング手順を実装しています。開発端末の `127.0.0.1` で待つループバック受け口は削除しました。

`begin_login` は 1〜64 文字の表示可能な ASCII の端末名を検証し、生成した `SessionKey` で署名した開始要求を `POST /v1/cli-logins` へ送ります。201 応答では、`verificationUrl` が指定オリジンと `/#cli-login=` と `loginId` の連結に完全一致すること、確認コードが 8 文字の Crockford base32 であること、手続き期限が現在時刻より後であること、照会間隔が正数であることを検証します。確認コードは表示専用（`XXXX-XXXX` 形式）として扱い、CLI から再送せず、`Debug` 出力にも含めません。

`wait_for_session` は必須の待機上限（手続き期限以下）と `Clock`・`Sleep` を受け取り、要求した待機時間の累計、外部時計、単調時計の最大値で期限を判定します。照会は 1 回の送信（`send_with_attempts` を 1 に制限）で `POST /v1/cli-logins/:id/session` を呼び、汎用再送による間隔違反を防ぎます。202 または 429 を受け取った場合は、開始時に受け取った間隔（5 秒）と `Retry-After` の大きい方を待機上限の範囲で待ちます。

照会応答を失った場合は同じ鍵で `GET /v1/session` を呼び、公開鍵の Thumbprint が一致すれば確立済みとして回復します。開始失敗、401 などの終了応答、待機上限の到達時は鍵を破棄します。手続きの期限 10 分と照会間隔 5 秒は設計判断に沿いますが、CLI Human Session と Workload Session の有効期間と公開コマンドでの待機表示は未確定・未接続です。

## 応答と再試行

成功応答は JSON のキーと型を検証し、未知のメンバーを拒否します。申請の reason は既知の理由を列挙値に変換し、未知の理由は本文を保持せず Unrecognized にします。セッション照会では公開鍵の Thumbprint を照合します。取得の 201 は target が GitHub Installation Access Token であること、トークンが空や NUL を含まないことを確認し、Credential に移します。409・502 の JSON 状態本文は Credential と区別した列挙値で返し、problem 応答の 409 は Conflict にします。

リダイレクトは追跡せず、全 3xx を拒否します。応答本文の上限は 64 KiB です。Transport は読み取り中にこの上限を守り、Client も受領後に検査します。不正 JSON、未知の状態、型違いは失敗とし、エラーに本文や解析器の詳細を含めません。応答バッファーは drop 時に消去しますが、serde_json の中間値と Credential のメモリー消去は保証しません。

一操作の送信は最大二回です（ペアリングの照会を除く）。NotSent、Lost、503 の場合だけ、同じ本文を新しい nonce で一度再送します。申請は同じ idempotencyKey、取得は同じ acquisitionId を維持します。取得の応答を二回失っても三回目や新しい acquisitionId による自動再取得は行いません。取り消しの 409 は申請照会で現在の状態を返します。失効報告の 409 は Conflict を返し、Grant ID を持つ呼び出し側が Grant 照会で `revocation.actor` と結果を確認します。Provider の失効確認とは区別します。ログアウトの応答を失った場合、再送の 401 だけでは前回の取り消し成功を確認できないため、SessionRejected を返します。

## 申請から実行までの合成

`apps/cli/src/flow.rs` はセッション照会、申請、必要な場合の承認待ち、取得、子の実行、Provider への失効要求、Broker への結果報告を順に行います。待機上限と照会間隔は必須の引数で、既定値はありません。照会間隔が 0 なら通信前に拒否します。ProviderRevoker は注入する境界だけを定義し、本番の失効担当は未決のままです。

Deny、評価失敗、セッション照会の失敗、拒否・期限切れ・取り消し、取得失敗では子を起動しません。Permit は一回の申請から取得へ進み、Require Approval は同じ申請 ID と内容ハッシュの approved を確認してから進みます。Grant ID がなければ取得しません。承認画面の URL は Require Approval の場合だけ結果に保持し、要約に表示します。公開コマンドの待機中の表示は未接続です。

待機上限は単調時計の経過時間と要求した sleep の累計の大きい方で判定します。上限到達後の承認を採用せず、取り消しを論理的に一回試みて終了します。待機上限が 0 なら直ちに取り消しを試みます。Transport の一呼び出しの時間制限は呼び出し側の責務で、この同期 API は停止中の通信を中断しません。取り消しの通信再試行と 409 後の照会は BrokerClient の規則に従い、競合で approved を確認しても子は起動しません。

取得では acquisitionId を一回生成し、再試行を BrokerClient に任せます。201 以外の発行状態と応答喪失を別の取得結果として保持し、新しい acquisitionId で取り直しません。失効要求は既存の実行 API を介して一回行い、Broker へは Provider の結果をそのまま報告します。報告の 409 は Grant 照会で対象 issuanceId、受領者の報告、同じ失効結果を照合します。Broker への報告失敗や照会結果は Provider の結果を書き換えません。

`FlowOutcome` は申請、待機、取得、実行、報告の結果を分けて保持します。`report::summarize_flow` は解析済みの分類、検証済みの承認 URL、期限だけを使い、トークン、引数、環境、応答本文を含めません。未受領でも有効な可能性がある発行状態では possiblyValidUntil を表示します。子自身の標準出力・標準エラーは、この要約の管理対象外です。

## 検査の範囲

`apps/cli/tests/broker.rs` の偽 Transport は、全操作の URL の完全一致、SessionKey の公開鍵による署名検証、本文の digest、nonce の重複なし、署名期間を観測します。不正な入力、状態と HTTP ステータスの対応、危険な応答の拒否、再送時の本文維持と送信回数、エラーと Credential の Debug の秘密非表示も確認します。ペアリングについても、`LoginClient` の開始要求、URL の厳密一致、5 秒と `Retry-After` の待機、待機上限と終了時の鍵破棄、応答喪失時の `GET /v1/session` 回復、確認コードの Debug・エラー非表示を検証します。

`apps/cli/tests/flow.rs` は状態を持つ偽 Broker と実際の `/bin/sh` の子で合成を検査します。拒否・失敗・失効セッション・承認待ち終了・取得の 409／502／応答喪失では marker ファイルが作られないこと、待機上限で取り消しが一回であることを確認します。Permit と承認後の起動、子だけへの合成トークンの設定、親環境の不変、終了 0・23・signal 15・起動失敗それぞれでの失効一回と報告本文も確認します。Provider の三結果と報告 409／503 の組み合わせ、要約と Debug の秘密非表示、Require Approval だけの承認 URL 表示を検査します。

### Rust とローカル workerd/D1 の統合

`pnpm run test:cli:workerd` は `apps/cli/examples/broker-driver.rs` と本物の Broker（試験用 Worker でペアリング経路を有効化）を接続します。driver は OS 乱数から新しい鍵を生成して `LoginClient` でペアリングを開始・待機し、harness が別端末の Console として偽 OP へのログインと確認コード入力・承認を実行します。Transport は標準入出力の一要求一行 JSON で、本文だけを base64url にし、harness が Miniflare の dispatchFetch に中継します。CLI のネットワーク Transport、公開ログインコマンド、本番入口は使いません。

ペアリングでは、別鍵・別手続きの承認混同の拒否、拒否や確認コード 5 回誤入力によるロック、5 秒間隔の 429 と `Retry-After` 待機、試験用期限による期限切れ、確立後の再照会 409、ログインだけでは `grants` と `issuances` が増えないことを確認します。確立後は Rust が署名したセッション照会、申請作成・照会・取り消し、Grant 照会を Broker が受理することを確かめます。Permit と Console の経路で個別承認した申請は、201 の取得後に実際の子プロセスを起動します。子は合成トークンの一致を確認して marker を作り、試験用 Revoker の確認結果を受領者として報告します。Grant 照会でも `revocation.actor = recipient` と confirmed を確認します。この確認結果は合成であり、GitHub での失効確認ではありません。

個別承認した Grant の別 acquisitionId は 409 となり、Console の拒否と Policy の Deny では marker が作られません。同じ署名の要求を八件並行で中継すると一件だけ受理されます。取得の 201 応答を捨てた場合は、同じ acquisitionId の再送が delivered の 409 となり、発行記録と偽 Provider の呼び出しは一件だけ増え、子は起動しません。

署名付きログアウトの筋書きでは、Node 側の試験用署名者が driver と同じ CLI Human Session に属する別の Workload Session からログアウトします。Rust が申請を終え、Credential を取得する前に取り消しを入れると、取得は 401 となり、追加の発行と子の起動は起きません。

検査は driver の stdout・stderr、201 の取得応答以外の中継応答、D1 の全利用者テーブルに合成トークンや確認コードの平文がないことを確認します。OP と GitHub はメモリー内の偽サービスに限定し、他の外向き fetch を拒否します。試験用 Worker は既存の Broker 統合検査と共用し、本番の依存や配布物は変更しません。

TLS の信頼の起点、公開コマンド `mitomein login` と seed の保持、CLI・Workload セッション期限の確定と本番配線、実 OP/GitHub での利用・失効、実端末ブラウザ・SSH 先からの到達性、リモート Workers/D1 は未検証です。[完了条件](acceptance.md)全体の達成とは扱いません。
