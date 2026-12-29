# CLI の内部 API とオフライン検査

[MVP](README.md) · [名前付きセッション](cli-session.md) · [開発環境と検証](engineering.md) · [完了条件](acceptance.md)

`apps/cli/src/main.rs` は `--help`、`--version` と、一回の起動で完結する公開コマンド `mitomein run`、および名前付きセッションを扱う `mitomein login`・`mitomein run --session <name>`・`mitomein logout` を提供します。`apps/cli/src/broker/https.rs` の `HTTPS Transport` と `command`・`config`・`session` を接続し、設定・申請・トラストアンカーを検証してから実行します。`--session` を付けない `mitomein run` は従来どおりメモリー内だけのセッションを使い、名前付きセッションの保存領域・束縛・期限・終了コードの詳細は [名前付きセッションと再利用](cli-session.md) にまとめています。

## 委譲管理との境界

[CLI の委譲管理](cli-presets.md)は、permissions の発見、集合と Policy の一覧・詳細・複製、作成・廃止・取り消しの提案を扱います。署名付き POST /v1/delegation は 202 で提案 ID を返すだけで、本人が Console で受理するまで委譲状態を変えません。応答喪失やエラーから変更を自動再送しません。

CLI Session 条件の self は、ローカルの保存名ではなく実際の Workload Session ID へ解決します。同名でログインし直しても、以前の Policy を引き継ぎません。名前付きセッション、実行申請、資格情報の既存プロトコルは維持します。以下は実行側の契約で、管理コマンドの詳細はリンク先を参照してください。

## 公開コマンドと実行時設定

`apps/cli/src/command.rs` は `mitomein --help`、`mitomein --version`、`mitomein login`、`mitomein logout`、`mitomein run --config <path> --request <path> [--session <name>] -- <program> [args...]` の引数を解析します。`--config`（`run` では `--request` も、`login`/`logout` と名前付き `run` では `--session` も）は順序を固定せず必須とし、重複、未知のオプション、`--` の欠落、空のコマンド名は使用法の誤り（`UsageError`）とします。設定・申請ファイルのパス、実行するコマンド名、子プロセスへの引数は UTF-8 へ変換せず `OsString` のまま引き渡します。

`apps/cli/src/config.rs` の `RunConfig::parse` は、10 個のキーをすべて必須とする JSON 設定を受け取ります。環境変数からの読み取りと既定値の補完は行わず、キーの過不足や型違いを拒否します。呼び出し側は `trustAnchorsFile` を読み込み、`TrustAnchors::from_pem` で検証してから `HttpsTransport` を組み立てます。

| 設定キー | 型と制約 | 用途と安全な例（実秘密なし） |
| --- | --- | --- |
| `brokerOrigin` | `BrokerOrigin::parse` を通る HTTPS オリジン | 送信先オリジン（例: `https://broker.example`） |
| `trustAnchorsFile` | 絶対パス | TLS 信頼の起点となる PEM ファイル（例: `/etc/mitomein/ca.pem`） |
| `label` | 1〜64 バイトの表示可能 ASCII（`0x20..=0x7e`） | 確認画面に出る未検証端末名（例: `workstation-ssh`） |
| `signatureLifetimeSeconds` | 1 以上 `9007199254740991` 以下の整数 | 署名有効期間（例: `60`。Broker の `SIGNATURE_MAX_VALIDITY_SECONDS` 以下にする） |
| `connectTimeoutSeconds` | 1 以上かつ `Instant` に加算可能な整数 | 名前解決・接続・TLS 確立の待機上限（例: `10`） |
| `requestTimeoutSeconds` | 1 以上かつ `Instant` に加算可能な整数 | 1 回の HTTP 通信全体の上限（例: `30`） |
| `loginWaitSeconds` | 1 以上の整数 | ペアリング完了までの待機上限秒数（例: `600`） |
| `approvalWaitSeconds` | 0 以上の整数 | 個別承認の待機上限秒数（例: `300`） |
| `approvalPollIntervalSeconds` | 1 以上の整数 | 個別承認の照会間隔秒数（例: `5`） |
| `providerRevocation` | `"not-requested"` または `"recipient"` | 失効を要求しない従来動作、または CLI による GitHub トークンの失効 |

`config::request_body` は `intent`、`environment`、`github`、`grantDurationSeconds` の 4 キーだけを含む申請 JSON を受理します。呼び出し側からの `idempotencyKey` 指定は拒否し、内容検証後に OS 乱数 16 バイトから 22 文字の base64url を生成して付与します。一回の起動で一つの申請だけを扱うため、利用者が冪等キーを管理する必要はありません。

`apps/cli/src/session.rs` の `session::run` は、ペアリング開始時に `Open: <verificationUrl>`、`Code: <XXXX-XXXX>`、`Expires: <Unix 秒>` をこの順で出力先（本番合成では標準エラー）へ一回書き出します。標準出力は子プロセスに譲り、実行完了後に `report::summarize_flow` の要約、`"not-requested"` の場合だけ `"Provider での失効は要求していない"`、ログアウト結果（`"ログアウトした"` または `"ログアウトを確認できなかった"`）を出力します。

| 終了コード | 条件 |
| --- | --- |
| 子の終了コード | 子プロセスが起動して終了した場合。Unix のシグナル終了は `128 + シグナル番号` |
| `2` | 使用法・設定・申請の誤り（申請の乱数取得失敗を含む）、トラストアンカー読み込みや HTTPS 初期化の失敗（通信前に汎用メッセージを出して終了） |
| `3` | ペアリング失敗（拒否、期限切れ、ロック、待機上限、乱数取得・出力・通信・TLS 失敗） |
| `4` | 申請・照会の結果として子を起動しなかった場合（セッション照会失敗、Deny、評価失敗、拒否・期限切れ・取り消し、承認待ち上限、取得失敗、受領した Credential の期限が不正または経過済み） |
| `5` | 子の起動または待機に失敗した場合 |

ログアウトの失敗は終了コードを上書きしません。また、`--session` を指定しない一回完結の `mitomein run`（`session::run`）では鍵をファイルや環境変数に保存しないため、コマンドを実行するたびに別端末の Console での承認と確認コード入力が必要です（保存して再利用する場合は [名前付きセッションと再利用](cli-session.md) を参照）。`SessionKey::generate()` が生成した 32 バイトの seed は一回の `session::run` のメモリー内に限定し、`begin_login` で 409 を受けた場合だけ新しい鍵で一回やり直します。`LoginSession::Recovered` も確立として扱い、確立後は `flow::run` や要約出力の成否にかかわらず `BrokerClient::logout()` を一回呼んだうえで鍵を破棄します。一方で、プロセスの panic や `SIGINT`・`SIGKILL` などの強制終了時はログアウトと失効報告を行えず、セッションは期限まで残ります。`"not-requested"` では `NotRequested`（常に `Revocation::Unknown`）を使います。`"recipient"` でも失効に失敗した場合や CLI 自身が強制終了した場合は、発行済みトークンが GitHub 側の有効期限まで使える可能性があります。

## CLI による GitHub トークンの失効

`"recipient"` は子の終了検知後（起動失敗時を含む）、または期限異常で子を起動しなかった場合に、受領したトークン自身で `DELETE https://api.github.com/installation/token` を一回だけ呼びます。本文はなく、Bearer 認証、`Accept: application/vnd.github+json`、`X-GitHub-Api-Version: 2022-11-28` を使います。宛先は設定から変更できず、Broker とは別の HTTPS Transport が固定オリジンを検査します。トラストアンカーと二つのタイムアウトは Broker 用の設定を共用し、GitHub 用 Transport の初期化失敗は通信前に終了コード `2` で止めます。

204 だけを `confirmed`、4xx と送信前の失敗（`NotSent`）を `failed`、その他のステータスと応答喪失（`Lost`）を `unknown` とします。UTF-8 でない値や表示可能 ASCII（空白を除く）以外を含むトークンは送信せず `failed` にします。再試行と転送は行わず、応答本文は読みません。CLI が作る Authorization 文字列は送信後に消去しますが、HTTP ライブラリ内部の複製までの消去は保証しません。

GitHub の結果はトークンを含めず受領者として Broker に報告し、一回完結の実行ではその後にログアウトします。Provider の結果と Broker 報告の成否を別々に表示し、どちらの失敗も子の終了コードを上書きしません。`"not-requested"` は従来の設定・出力を維持し、GitHub に送信せず `unknown` を報告します。この場合も監査上は失効要求が記録される既存の制限があります。

## HTTPS Transport

`apps/cli/src/broker/https.rs` は、呼び出し側が明示した信頼の起点だけを使う同期 HTTPS 実装を提供します。`TrustAnchors::from_pem` は PEM バイト列から 1 件以上の証明書を解析し、証明書がない場合、PEM が壊れている場合、TLS ルートストアへ追加できない場合は `HttpsConfigError`（`NoCertificate`、`InvalidPem`、`Tls`）で拒否します。`HttpsConfig` には送信先 `BrokerOrigin`、解析済み `TrustAnchors`、1 秒以上かつ現在時刻へ加算可能な `connect_timeout_seconds` と `request_timeout_seconds` が必須であり、既定値や暗黙のルート証明書集合（OS 信頼ストアや `webpki-roots`）は持ちません。本番環境でどの CA を信頼の起点にするかは、本稼働前に Human が決定します。

`HttpsTransport::send` は、要求 URL が設定オリジンと `"/"` の連結で始まる場合だけ HTTP/1.1 で送信し、別オリジンや `http://` は送信せずに `NotSent` を返します。プロキシ環境変数、Cookie、自動リダイレクト（3xx をそのまま返す）、圧縮（`Accept-Encoding: identity`）、アイドル接続の再利用と自動再試行をすべて無効化し、本文がある要求には、空の本文も含めて明示的な `Content-Length` を付けます。本文なしの要求には `Content-Length` も `Transfer-Encoding` も付けず、署名時の本文の有無を保ちます。DELETE の応答本文は読みません。それ以外の応答本文は `MAX_RESPONSE_BYTES + 1` バイト（64 KiB + 1 バイト）までしか読まず、超過の判定を `BrokerClient` に渡します。`Retry-After` は `9007199254740991` 以下の十進数字（秒数）だけを解釈し、日付形式や不正値は `None` にします。名前解決、TCP 接続、TLS ハンドシェイク、名前解決・接続の時間切れは接続層で詳細を消去して `NotSent` とし、送信開始後の失敗や分類できない失敗は `Lost` に分類します。`HttpsTransport` は `Debug` を実装せず、エラーもヘッダー、本文、URL クエリー、TLS ライブラリの詳細を含めません。あわせて `SystemClock`（`UNIX_EPOCH` より前は `0`）と `ThreadSleep` を提供します。

`apps/cli/Cargo.toml` には `ureq =3.6.0`（`default-features = false`、`rustls-no-provider`）、`rustls =0.23.49`（`default-features = false`、`ring`・`std`・`tls12`）、`log =0.4.35`（`max_level_off`）を `=` で固定しました。採用理由、推移的依存、ビルドスクリプト、制限事項は次のとおりです。

- **選定と情報露出対策**: `std` の同期 API と整合し、ルート証明書を呼び出し側の集合に限定でき、リダイレクト・プロキシ・接続再利用・圧縮を設定で無効化できるため `ureq` を採用し、HTTP/1.1 の応答・分割転送解析を自前で実装・検証する費用を避けました。暗号プロバイダーは `ring` 一つに限定し、`log` は `max_level_off` でコンパイル時に無効化して `ureq` と `rustls` の内部診断からヘッダーや TLS 詳細が漏れないようにしています。
- **推移的依存とビルドスクリプト**: `Cargo.lock` には 29 個のクレートを追加しました（主な系列は `ureq-proto`・`http`・`httparse`・`bytes`・`utf8-zero` と `rustls`・`rustls-pki-types`・`rustls-webpki`・`ring`・`untrusted`・`subtle`・`once_cell`・`log`、および `ring` の `getrandom 0.2.17`・`cc`・`find-msvc-tools`・`shlex`・WASI/Windows 向け補助クレート）。うち `build.rs` を持つ新規クレートは `ring`（`cc` で C・アセンブリの暗号実装をビルド）、`httparse`（`rustc` 版と SIMD 設定を検出）、`rustls`（有効機能では空処理）、Windows 向け `windows_*` 群です。この確認はビルド時処理の特定であり、独立した暗号監査や供給網全体の監査ではありません。
- **境界検査と `ring` の非推奨注記**: `scripts/check-boundaries.mjs` は `cargo tree -p mitomein --locked --offline -e normal` に `webpki-roots`、`rustls-native-certs`、`rustls-platform-verifier`、`openssl-probe` が現れると失敗します。また `rustls 0.23.49` は耐量子鍵交換を持たない理由で `rustls::crypto::ring::default_provider` を非推奨としており（証明書検証の欠陥ではありません）、`https.rs` では一箇所で明示許可しています。これは HTTP 署名側の ML-DSA-65 には影響しませんが、本番環境での TLS 暗号スイート選定と適合性は別途評価を要します。

## ローカル実行 API

`apps/cli/src/exec.rs` は取得に成功し、期限が受領時刻より後の場合だけ子を起動し、子の `GH_TOKEN` に取得値を設定します。既存の `GH_TOKEN`、`GITHUB_TOKEN` と両 Enterprise 用トークン変数は引き継ぎません。CLI 自身の環境、親シェル、永続的なログイン情報は変更しません。

正常終了、非ゼロ終了、シグナルによる子の終了を検知した後と、起動に失敗した場合に、失効アダプターを一回呼びます。受領した Credential の期限が欠落・不正・経過済みの場合も、子を起動せずに一回呼び、期限は推測せず「確認できていない」と表示します。このような Credential は、型の境界により失効アダプター以外へ渡せません。応答の token、発行 ID、失効対象が不正な場合と未知の項目がある場合は、従来どおり受領として扱わず拒否し、失効も要求しません。プロセスの結果と失効結果（確認済み・失敗・不明）は別々に返します。ネットワーク処理や既定の取得先はありません。

`cargo test --locked -p mitomein` は合成トークンで取得失敗時の起動阻止、環境の分離、終了と失効の結果を確認します。環境とシグナルのテストは Unix 向けです。実装はトークンやアダプターの応答本文を出力しませんが、子自身による秘密の出力や子孫への継承は防ぎません。親プロセスの強制終了、アダプターの panic、子孫プロセスの終了管理と実際の失効確認は、この API の検証範囲外です。

## Broker プロトコル

`apps/cli/src/broker/` は、セッション照会・ログアウト、申請作成・照会・取り消し、Grant 照会、Credential 取得、失効結果の報告と、`https::HttpsTransport`・`SystemClock`・`ThreadSleep` を提供します。プロトコルクライアント自体は通信、時刻、nonce 用の乱数、待機を trait で受け取り、Broker の HTTPS オリジンと署名の有効期間を必須とし、既定値を持たせません。

送信先は検証済みオリジンと固定パス、43 文字の base64url ID の連結だけで作ります。オリジンのパス、末尾の `/`、資格情報、クエリー、フラグメント、正規化で変わる表記は拒否します。セッション照会の Human・セッション ID は Broker の不透明な文字列として扱い、経路 ID の制約は適用しません。

申請は構築時に Broker と同じキー、型、安全な正整数、UTF-16 単位の文字数、リポジトリの非空・重複なし、権限値を検証します。構築後の本文は変更できません。各送信には 16 バイトの乱数から作る nonce と指定の有効期間を付け、SessionKey の hedged モードで署名します。POST は本文の Content-Digest を含み、取り消しには空オブジェクトを送ります。

`BrokerClient::logout()` は署名付きの `POST /v1/session/logout` に空オブジェクトを送り、200 の `humanSessionId` だけを受け取ります。Broker は署名元 Workload Session の CLI Human Session を本人の操作として取り消します。同じ Human の別の CLI Human Session と Console Session は取り消しません。ログアウト後は同じ鍵での照会・申請・取得と二回目のログアウトが 401 になります。一回完結の `mitomein run` は `session::run` の終了経路から、名前付きセッションは `mitomein logout` および `mitomein login` による上書き時にこのログアウトを呼び出します。

## ペアリングログイン API

`apps/cli/src/broker/login.rs` の `LoginClient` は、別端末のブラウザと組み合わせるペアリング手順を実装しています。開発端末の `127.0.0.1` で待つループバック受け口は削除しました。

`begin_login` は 1〜64 文字の表示可能な ASCII の端末名を検証し、生成した `SessionKey` で署名した開始要求を `POST /v1/cli-logins` へ送ります。201 応答では、`verificationUrl` が指定オリジンと `/#cli-login=` と `loginId` の連結に完全一致すること、確認コードが 8 文字の Crockford base32 であること、手続き期限が現在時刻より後であること、照会間隔が正数であることを検証します。確認コードは表示専用（`XXXX-XXXX` 形式）として扱い、CLI から再送せず、`Debug` 出力にも含めません。

`wait_for_session` は必須の待機上限（手続き期限以下）と `Clock`・`Sleep` を受け取り、要求した待機時間の累計、外部時計、単調時計の最大値で期限を判定します。照会は 1 回の送信（`send_with_attempts` を 1 に制限）で `POST /v1/cli-logins/:id/session` を呼び、汎用再送による間隔違反を防ぎます。202 では本文の `retryAfterSeconds`、429 では `Retry-After` を使い、開始時に受け取った間隔（5 秒）との大きい方を待機上限の範囲で待ちます。

照会の `NotSent` と 503 は鍵を保持し、開始時の間隔を待って再照会します。照会応答を失った場合と、その後の照会で 409 を受け取った場合は、同じ鍵で `GET /v1/session` を一回呼び、公開鍵の Thumbprint が一致すれば `expiresAt` を含めて確立済みとして回復します。このセッション照会の 401 はまだセッションがないことを示すだけなので、`NotSent`・`Lost`・503 と同様に開始時の間隔を待ってペアリング照会を続けます。開始失敗、ペアリング照会自体の 401、応答喪失前の 409、不正応答などの終了エラー、待機上限の到達時は鍵を破棄します。一時障害が続く場合も待機上限は延長しません。手続きの期限 10 分と照会間隔 5 秒は設計判断に沿い、`mitomein run` と `mitomein login` ではペアリング開始時に開始情報を標準エラーへ書き出します。名前付きセッションを含むローカル HTTPS E2E（`test:cli:https`・`test:cli:session`）は合成サービスで確認済みであり、CLI Human Session と Workload Session の本番有効期間の確定、同一 UID プロセスからの保存記録読み取りを受け入れるかの判断、および実環境での検証は未完了です。

## 応答と再試行

成功応答は JSON のキーと型を検証し、未知のメンバーを拒否します。申請の reason は既知の理由を列挙値に変換し、未知の理由は本文を保持せず Unrecognized にします。セッション照会では公開鍵の Thumbprint を照合します。取得の 201 は target が GitHub Installation Access Token であること、トークンが空や NUL を含まないことを確認し、Credential に移します。409・502 の JSON 状態本文は Credential と区別した列挙値で返し、problem 応答の 409 は Conflict にします。

リダイレクトは追跡せず、全 3xx を拒否します。応答本文の上限は 64 KiB です。Transport は読み取り中にこの上限を守り、Client も受領後に検査します。不正 JSON、未知の状態、型違いは失敗とし、エラーに本文や解析器の詳細を含めません。応答バッファーは drop 時に消去しますが、serde_json の中間値と Credential のメモリー消去は保証しません。

一操作の送信は最大二回です（ペアリングの照会を除く）。NotSent、Lost、503 の場合だけ、同じ本文を新しい nonce で一度再送します。申請は同じ idempotencyKey、取得は同じ acquisitionId を維持します。取得の応答を二回失っても三回目や新しい acquisitionId による自動再取得は行いません。取り消しの 409 は申請照会で現在の状態を返します。失効報告の 409 は Conflict を返し、Grant ID を持つ呼び出し側が Grant 照会で `revocation.actor` と結果を確認します。Provider の失効確認とは区別します。ログアウトの応答を失った場合、再送の 401 だけでは前回の取り消し成功を確認できないため、SessionRejected を返します。

## 申請から実行までの合成

`apps/cli/src/flow.rs` はセッション照会、申請、必要な場合の承認待ち、取得、子の実行、Provider への失効要求、Broker への結果報告を順に行います。待機上限と照会間隔は必須の引数で、既定値はありません。照会間隔が 0 なら通信前に拒否します。ProviderRevoker は注入する境界を定義し、本番では設定に応じて CLI の GitHub 失効アダプターを使います。

Deny、評価失敗、セッション照会の失敗、拒否・期限切れ・取り消し、取得失敗では子を起動しません。Permit は一回の申請から取得へ進み、Require Approval は同じ申請 ID と内容ハッシュの approved を確認してから進みます。Grant ID がなければ取得しません。承認画面の URL は Require Approval の場合だけ結果に保持し、要約に表示します。`flow::run` 自体は承認待ち中に待機表示を行いません。

待機上限は単調時計の経過時間と要求した sleep の累計の大きい方で判定します。上限到達後の承認を採用せず、取り消しを論理的に一回試みて終了します。待機上限が 0 なら直ちに取り消しを試みます。Transport の一呼び出しの時間制限は呼び出し側の責務で、この同期 API は停止中の通信を中断しません。取り消しの通信再試行と 409 後の照会は BrokerClient の規則に従い、競合で approved を確認しても子は起動しません。

取得では acquisitionId を一回生成し、再試行を BrokerClient に任せます。201 以外の発行状態と応答喪失を別の取得結果として保持し、新しい acquisitionId で取り直しません。失効要求は既存の実行 API を介して一回行い、Broker へは Provider の結果をそのまま報告します。報告の 409 は Grant 照会で対象 issuanceId、受領者の報告、同じ失効結果を照合します。Broker への報告失敗や照会結果は Provider の結果を書き換えません。

`FlowOutcome` は申請、待機、取得、実行、報告の結果を分けて保持します。`report::summarize_flow` は解析済みの分類、検証済みの承認 URL、期限だけを使い、トークン、引数、環境、応答本文を含めません。未受領でも有効な可能性がある発行状態では possiblyValidUntil を表示します。子自身の標準出力・標準エラーは、この要約の管理対象外です。

## 検査の範囲

`apps/cli/tests/github.rs` は偽 Transport で固定 URL、DELETE、三つのヘッダー、本文なし、一回限りの送信、各応答と通信失敗の分類、不正トークンの非送信、秘密の非表示を検査します。`session.rs` の試験は一回完結と保存セッションの両方で、子の終了、GitHub DELETE、Broker 報告、必要な場合だけログアウトという順序と、失効・報告の失敗でも子の終了コードを維持することを確認します。実 GitHub の失効と失効後の拒否は実環境で別途確認します。

`apps/cli/tests/https.rs` は、`fixtures/tls/` の試験用 CA、`localhost`・`127.0.0.1` 向けサーバー証明書（2126 年まで有効）、期限切れサーバー証明書、無関係 CA、公開済みの合成サーバー秘密鍵（本番用秘密ではなく、`generate.sh` の OpenSSL 3 手順で生成）を使い、プロセス内の `127.0.0.1:0` rustls サーバーへ接続して検査します。正しい CA での GET/POST/DELETE バイト一致、無関係 CA・期限切れ・名前不一致での要求非送信、3xx 非追跡、プロキシ環境変数無視、Content-Length 偽装と分割転送を含む 64 KiB + 1 バイト上限、安全な `Retry-After` 解釈、タイムアウトと接続拒否の `NotSent`/`Lost` 分類、別オリジン・空または不正 PEM・不正タイムアウトの拒否、エラーと `Debug` からの診断情報非表示を確認します。

`apps/cli/tests/command.rs` と `apps/cli/tests/session.rs` は、偽 Transport と一時 `HOME`・`XDG_RUNTIME_DIR`・`XDG_CONFIG_HOME`・`TMPDIR` を用い、引数の非 UTF-8 保持、不正設定や呼び出し側が指定した `idempotencyKey` の通信前拒否、16 バイト乱数の `idempotencyKey` 生成、開始・照会・申請・取得・子実行・失効報告（`unknown`）・ログアウトの順序、開始 409 での鍵差し替え再試行、全失敗経路と要約出力失敗時のログアウト、子の終了コードと Unix シグナル維持、ファイル非生成と秘密非表示を確認します。

`apps/cli/tests/broker.rs` の偽 Transport は、全操作の URL の完全一致、SessionKey の公開鍵による署名検証、本文の digest、nonce の重複なし、署名期間を観測します。不正な入力、状態と HTTP ステータスの対応、危険な応答の拒否、再送時の本文維持と送信回数、エラーと Credential の Debug の秘密非表示も確認します。ペアリングについても、`LoginClient` の開始要求、URL の厳密一致、5 秒と `Retry-After` の待機、待機上限と終了時の鍵破棄、応答喪失時の `GET /v1/session` 回復、確認コードの Debug・エラー非表示を検証します。

`apps/cli/tests/flow.rs` は状態を持つ偽 Broker と実際の `/bin/sh` の子で合成を検査します。拒否・失敗・失効セッション・承認待ち終了・取得の 409／502／応答喪失では marker ファイルが作られないこと、待機上限で取り消しが一回であることを確認します。Permit と承認後の起動、子だけへの合成トークンの設定、親環境の不変、終了 0・23・signal 15・起動失敗それぞれでの失効一回と報告本文も確認します。Provider の三結果と報告 409／503 の組み合わせ、要約と Debug の秘密非表示、Require Approval だけの承認 URL 表示を検査します。

### Rust とローカル workerd/D1 の統合

`pnpm run test:cli:workerd` は `apps/cli/examples/broker-driver.rs` と本物の Broker（試験用 Worker でペアリング経路を有効化）を接続します。driver は OS 乱数から新しい鍵を生成して `LoginClient` でペアリングを開始・待機し、harness が別端末の Console として偽 OP へのログインと確認コード入力・承認を実行します。Transport は標準入出力の一要求一行 JSON で、本文だけを base64url にし、harness が Miniflare の dispatchFetch に中継します。CLI のネットワーク Transport、公開ログインコマンド、本番入口は使いません。

ペアリングでは、別鍵・別手続きの承認混同の拒否、拒否や確認コード 5 回誤入力によるロック、5 秒間隔の 429 と `Retry-After` 待機、試験用期限による期限切れ、確立後の再照会 409、ログインだけでは `grants` と `issuances` が増えないことを確認します。確立後は Rust が署名したセッション照会、申請作成・照会・取り消し、Grant 照会を Broker が受理することを確かめます。Permit と Console の経路で個別承認した申請は、201 の取得後に実際の子プロセスを起動します。子は合成トークンの一致を確認して marker を作り、試験用 Revoker の確認結果を受領者として報告します。Grant 照会でも `revocation.actor = recipient` と confirmed を確認します。この確認結果は合成であり、GitHub での失効確認ではありません。

個別承認した Grant の別 acquisitionId は 409 となり、Console の拒否と未委譲・上限外による Deny では marker が作られません。同じ署名の要求を八件並行で中継すると一件だけ受理されます。取得の 201 応答を捨てた場合は、同じ acquisitionId の再送が delivered の 409 となり、発行記録と偽 Provider の呼び出しは一件だけ増え、子は起動しません。

署名付きログアウトの筋書きでは、Node 側の試験用署名者が driver と同じ CLI Human Session に属する別の Workload Session からログアウトします。Rust が申請を終え、Credential を取得する前に取り消しを入れると、取得は 401 となり、追加の発行と子の起動は起きません。

検査は driver の stdout・stderr、201 の取得応答以外の中継応答、D1 の全利用者テーブルに合成トークンや確認コードの平文がないことを確認します。OP と GitHub はメモリー内の偽サービスに限定し、他の外向き fetch を拒否します。試験用 Worker は既存の Broker 統合検査と共用し、本番の依存や配布物は変更しません。

### 実バイナリによるローカル HTTPS E2E

2026-12-14（UTC）に、対象コミット `a06f7b79faa103c37ef1e4a5364104b0f50292fa` で `pnpm run test:cli:https`（`scripts/check-cli-https.mjs`）と `pnpm run check` を実行しました。環境は Linux `6.8.0-1077-azure`（x86_64）、Node.js `24.24.0`、pnpm `11.25.0`、Rust `1.99.0-nightly`（`12c36e253 2026-08-10`）、Miniflare `5.20261019.2-beta` です。この実行では環境変数（`RUSTUP_TOOLCHAIN`）による上書きで、`rust-toolchain.toml` が指定する `1.94.0` ではなく `1.99.0-nightly` を使用しており、固定版 `1.94.0` での `pnpm run check` 全体と `test:cli:https` の通走は未検証です。なお、先に既定シェルの Node `26.12.1` で `pnpm run check` を実行した際は既存の監査テストが 5 秒の上限で時間切れとなりましたが、指定版 Node `24.24.0` での再実行ではテストや制限を変更せず全項目が成功し、39 Vitest ファイル・3,203 テスト、Rust の検査、`test:cli:workerd`、`test:cli:https`、ビルド、デプロイ dry run を通過しました。

この検査では `cargo build --offline --locked -p mitomein` でビルドした実バイナリを使い、`fixtures/tls/` の試験専用 TLS 資産（公開済みの合成 CA `ca.pem`、サーバー証明書 `server.pem`、合成秘密鍵 `server-key.pem`）を使うループバック上の Node HTTPS 中継（`https://localhost:<port>`）経由で Miniflare の Broker へ接続しました。Broker には動的な `PUBLIC_ORIGIN` と現在時刻を渡し、外向き通信はメモリー内の偽 OP と偽 GitHub（合成トークンを返す）だけに限定しました。別 Cookie 保持領域を持つヘルパーが同じ試験用 CA を使って HTTPS 経由で偽 OP の Console ログインと承認・拒否を行い、CLI には Console の Cookie を渡していません。

Permit 承認の経路では、実バイナリが標準エラーに `Open`、`Code`、`Expires` をこの順で一回ずつ出し、承認後に終了コード `0` で子プロセス（`sh`）を起動しました。子は `GH_TOKEN` の一致を確かめて marker を作成し、`cli_session_started` 監査 1 件と開始要求の公開鍵・thumbprint に一致する `workload_sessions` 1 件、受領者による `unknown` の失効報告、ログアウトによる CLI Human Session の取り消しを確認しました。標準出力は空のままで、要約には `"Provider での失効は要求していない"` と `"ログアウトした"` が出力され、両ストリーム・D1 の全アプリ表・一時 `HOME`/`XDG_*`/`TMPDIR` のいずれにも合成トークンや鍵ファイルは残りませんでした。あわせて、Console 拒否時の終了コード `3`（marker・追加セッション・GitHub 呼び出しなし）、無関係 CA 指定時の終了コード `3`（中継への HTTP 要求 `0` 件）、`loginWaitSeconds` 欠落設定時の終了コード `2`（要求 `0` 件）も確認しました。

この結果は試験専用 TLS と合成サービスによるオフライン検査であり、本番 Broker の証明書鎖と信頼の起点の選定、SSH 先からの到達性、実スマートフォンでの操作、Cloudflare が付与する `CF-Connecting-IP`・`CF-IPCountry`、実 Google・実 GitHub での利用と失効、リモート Workers/D1 は未検証です。なお、`a06f7b79` 時点の `test:cli:https` には後から接続した名前付きセッションを含んでいませんでしたが、名前付きセッションのオフライン HTTPS E2E は `test:cli:session`（[名前付きセッションの検査記録](cli-session.md#実装と検証の現在地)）で確認済みです。本番のセッション期限値、同一 UID プロセスからの保存ファイル読み取りを受け入れるかの判断、強制終了時にログアウトや失効報告を行えない制限は引き続き残るため、[完了条件](acceptance.md)全体の達成とは扱いません。
