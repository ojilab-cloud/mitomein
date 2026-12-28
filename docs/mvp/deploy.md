# Broker の本番設定とデプロイ手順

[MVP](README.md) · [開発環境と検証](engineering.md) · [配布権限の分離](../design/platform.md#ビルドとデプロイ) · [完了条件](acceptance.md)

この手順は本番反映の準備用です。配布設定の `console-login` モードは、環境変数から Console ログイン用の D1 と vars を読み込み、`cli-pairing` モードは署名・CLI 用 vars も読み込みます。`github-link` は Console に GitHub 本人連携用の Client ID と Client secret の Store 宣言だけを加え、[`github-org`](deploy-github-org.md) は組織連携・Webhook・Queue 同期を加え、CLI と申請・発行は取り込みません。`github-issuance` は CLI・本人連携・組織連携・申請・発行・Webhook 用の設定を読み込みます。モード未指定では従来どおりバインディングがなく、いずれのモードも公開 HTTP 経路を追加しません。GitHub の対象解決は D1 の明示的な組織連携と有効な App 設定を使います。以下のリモート操作は、Human が対象と実行時期を認めてから行います。

## 実行者と判断の前提

[技術選定](../design/platform.md#ビルドとデプロイ)に従い、ビルド担当は本番の秘密を持たず、反映担当が検証済み成果物を配布します。反映担当は Human が認めた Cloudflare アカウントの D1 作成・更新、Worker 反映・Secrets 設定、採用する公開経路の設定に必要な権限だけを使います。実際の付与権限とリポジトリの保護設定を記録し、Mitomein から取得できる権限で Broker 自身や配布経路を変更できないことを確認します。

実行前に、[Human が決める事項](README.md#実装前に詰める判断)を確定し、その決定への参照を作業記録に残します。この文書に本番の値や秘密は記載しません。

| 判断する対象 | 参照する設計・未決事項 |
| --- | --- |
| 唯一の Human の登録、本人による Policy の設定と承認手段 | [セッションの確立、委譲権限と Policy](README.md#実装前に詰める判断) |
| 許可する Workspace と OAuth クライアント、各期限（CLI ペアリング・CLI セッションを含む）と発行上限、署名の時刻条件 | [Human の本人確認](../design/human.md)、[有効期間と署名](README.md#実装前に詰める判断) |
| D1 の対象アカウント、配置条件と作成・適用の時期 | [保存の責務](../design/storage.md#保存の責務)、[運用](README.md#実装前に詰める判断) |
| PUBLIC_ORIGIN のドメイン、HTTP 経路と HSTS、OAuth のリダイレクト URI、CLI の TLS 信頼の起点 | [Console と本人確認](../design/human.md)、[CLI の HTTPS Transport](cli.md#https-transport)、[運用](README.md#実装前に詰める判断) |
| GitHub App と秘密鍵、対象解決で信頼する根拠、失効の担当 | [GitHub での委譲](github.md)、[Credential の管理](../design/credentials.md) |
| 監査記録・開始元 IP と国の保存期間、期限切れ CLI ログイン手続きの掃除、改変対策と復旧時の扱い | [運用](README.md#実装前に詰める判断)、[保存層](../design/storage.md) |

Broker への CLI ペアリング経路は登録済みですが、Console ログイン設定群（`OIDC_*`、`CONSOLE_*_LIFETIME_SECONDS`）と CLI 用の 3 つの有効期間など必須設定群が揃うまでは 4 経路とも 503 を返します。CLI 側の単独 `mitomein login` と `$XDG_RUNTIME_DIR/mitomein` への seed 保存は実装・オフライン検証済みですが、同一 UID からの読み取り受け入れ可否と本番有効期間の判断、管理手段と GitHub の実環境検証には未完了の部分が残ります。デプロイ完了と [MVP の完了](acceptance.md)は別に判定します。試験用 Human、OP、鍵、解決器を本番へ追加して未接続部分を補いません。

## 1. D1 の作成とバインディング

反映担当は承認されたアカウントを選び、リポジトリのルートで `pnpm exec cf d1 create --name <承認された名前> --read-replication-mode disabled` を実行します。[保存層の設計](../design/storage.md#保存の責務)に従い、読み取りレプリカは使用しません。配置を指定する場合の `--jurisdiction` または `--primary-location-hint` は、対象環境の判断に従って指定します。配置を省略すると CLI が実行者に近い場所を選ぶため、省略の可否も先に確認します。

返された UUID とアカウントの対応を確認します。後述の `console-login`、`cli-pairing`、`github-link`、`github-org`、`github-issuance` モードでは、`MITOMEIN_D1_ID` にその UUID を渡します。それ以外の構成は `apps/broker/cloudflare.config.ts` の Worker の `env` に `DB` を D1 バインディングとして追加します。いずれも cf の `bindings.d1` の `id` に UUID を指定し、自動作成に任せません。番号付き SQL の適用先と `DB` の参照先は同じ UUID に揃えます。D1 を作成しただけではスキーマも Human の権限も作られません。

`DB` が欠けた認証・申請経路は 503 になります。scheduled ハンドラーも DB 欠落時は保存処理を行わず失敗します。空の DB や不一致のスキーマによる SQL 例外を、設定欠落の 503 と同一視せず、次の適用が成功するまで公開しません。

## 2. マイグレーションの適用

登録済み Human が本人 1 人だけであることを確認します。新しい委譲モデルは旧 Policy、版、Policy Approval、Delegation Permission と互換性を持たず、旧設定から自動承認しません。この改訂は新規配置を前提とし、本人が不変の Permission Set と独立した Policy を新たに作成します。Console での作成が最終承認です。既存環境への移行と旧環境の停止・復旧は別途合意した手順で実施し、Worker の差し戻しだけで委譲の状態が戻ると扱いません。

反映担当は対象コミットと UUID を照合して、ルートから順に実行します。cf CLI は DB 名やバインディング名ではなく UUID を受け取ります。

1. `pnpm exec cf d1 migrations list <D1のUUID> --dir apps/broker/src/store/migrations` で未適用ファイルを確認します。
2. `pnpm exec cf d1 migrations apply <D1のUUID> --dir apps/broker/src/store/migrations` で確認プロンプトを読み、番号付き SQL を順に適用します。
3. 同じ `migrations list` を再実行し、未適用がないことを確認します。失敗したら Worker の反映へ進まず、適用履歴と実スキーマを調べます。

適用履歴の表は既定の `d1_migrations` を使い、ファイル名や適用済み SQL を後から変更しません。`migrations list` も履歴表を準備する処理を含むため、書き込み権限を要する操作として扱います。既存 DB への適用前には、Human が認めた復旧手段と復旧点を確認します。CLI の警告どおり、適用中に DB を利用できない可能性があります。

ローカルだけで検証するときは、各コマンドに必ず `--local --persist-to <使い捨て状態ディレクトリ>` を付け、合成 UUID を使います。`--local` を外して再試行するとリモート操作になるため、ローカルのエラー時にも外しません。

## 3. vars と Secrets の準備

[設定解析](../../apps/broker/src/config/env.ts)には既定値も試験用の値もありません。非秘密の文字列は cf の Worker `env` に text バインディングとして設定し、秘密は Secrets Store バインディングとして宣言します。従来の Wrangler 用の設定を追加せず、cf の設定形式を使います。

| 設定 | 用途と形式 |
| --- | --- |
| `DB` | D1 バインディング。全ての認証・申請経路に必要 |
| `PUBLIC_ORIGIN` | 署名の送信先と Console の共通 HTTPS オリジン。末尾の `/`、パス、クエリー、資格情報は不可 |
| `SIGNATURE_CLOCK_SKEW_SECONDS`、`SIGNATURE_MAX_VALIDITY_SECONDS` | Human が決める時刻許容差（0 以上）と署名最大有効期間（正数） |
| `APPROVAL_DURATION_SECONDS`、`MAX_GRANT_DURATION_SECONDS`、`PERMIT_MAX_ISSUANCES` | 承認期間、Grant 期間の上限、Permit の発行上限。全て正数 |
| `OIDC_ISSUER`、`OIDC_CLIENT_ID`、`OIDC_HOSTED_DOMAIN` | 信頼する HTTPS issuer、クライアント、許可ドメイン |
| `OIDC_CLIENT_SECRET_STORE` | Store の `MITOMEIN_OIDC_CLIENT_SECRET`。空でないクライアント秘密 |
| `OIDC_ALGORITHMS` | 許可する `RS256`、`Ed25519` のカンマ区切り。空白、重複、未知の方式は不可 |
| `CONSOLE_SESSION_LIFETIME_SECONDS`、`CONSOLE_LOGIN_LIFETIME_SECONDS` | Console セッションとログイン手続きの期限。全て正数 |
| `CLI_LOGIN_LIFETIME_SECONDS`、`CLI_SESSION_LIFETIME_SECONDS`、`WORKLOAD_SESSION_LIFETIME_SECONDS` | CLI ログイン手続き（設計判断により `600` 秒）と、時間未指定の CLI Human Session・Workload Session の既定期間。全て正数で、`WORKLOAD_SESSION_LIFETIME_SECONDS <= CLI_SESSION_LIFETIME_SECONDS` が必要。既定 6 時間の運用では後二つを `21600` に保つ |
| `CLI_SESSION_MAX_HOURS` | 任意。Console で本人が明示選択する時間の上限（1〜24 の整数）。未設定は従来の Workload Session 期間以下かつ最大 24 時間。不正値は CLI ペアリングを 503 にする。`24` を指定しても時間未指定の既定期間は変わらない |
| `GITHUB_APP_CLIENT_ID` | 空でない GitHub App の Client ID。本人連携、組織の新規連携・再連携、対象解決と Credential 取得に必要 |
| `GITHUB_APP_CLIENT_SECRET_STORE` | Store の `MITOMEIN_GITHUB_APP_CLIENT_SECRET`。本人連携と組織の新規連携・再連携に使う。発行された User Access Token は保存せず、その場で個別失効を試みる |
| `GITHUB_APP_SLUG` | App の URL 上の slug。英数字とハイフンのみ。Console のインストール先 URL を作る |
| `GITHUB_APP_PRIVATE_KEY_STORE` | Store の `MITOMEIN_GITHUB_APP_PRIVATE_KEY`。PKCS#8 PEM の RSA 秘密鍵。2048 ビット以上。PKCS#1 は拒否 |

整数は 10 進の整数文字列で指定し、安全な整数の範囲に限ります。小数、指数表記、符号、前後の空白は拒否します。不正・欠落のある設定群は利用不可となり、対応する経路が 503 を返します。GitHub App 設定または D1 の未解除の連携が利用不可なら対象解決は失敗します。組織・installation ID の不一致や GitHub での確認失敗でも Decision が failed となり、Grant を作りません。これは Policy による Deny と区別します。

対象は `github_installation_bindings` の installation ID と組織 ID に一致する未解除の連携で解決します。連携の登録・解除は信頼の起点を変えるため Human が判断します。Console での新規連携と再連携は、本人連携済みの Human が GitHub OAuth で本人 ID と対象組織の admin を示し、callback 成功時だけ確定します。自分が作成した連携の解除は、現在の Console セッションと同一オリジンの JSON 操作で確定し、GitHub 再認可は不要です。[登録手順](github-app-registration.md#3-console-の本人連携と組織連携)に従い、本人の GitHub user ID を先に登録します。検出表から連携や委譲権限を推定しません。1 申請は重複のない 1〜10 リポジトリ ID です。申請時・発行時に App JWT で Installation の組織と停止・権限を再確認し、別の読み取り用トークンで本人が現在も組織の owner であることを確認します。さらに、発行応答のリポジトリ ID 集合と全所有者 ID を照合します。選択外の private repository の発行拒否と実応答の完全性は実環境で別途確認します。

CLI ペアリングの 4 経路（`POST /v1/cli-logins`、`POST /v1/cli-logins/:id/session`、`GET /v1/console/cli-logins/:id`、`POST /v1/console/cli-logins/:id/decision`）は、`DB`、署名設定（`PUBLIC_ORIGIN`、`SIGNATURE_*`）、Console ログイン設定群（`OIDC_*`、`CONSOLE_*_LIFETIME_SECONDS`）、および上記 3 つの CLI 有効期間がすべて有効なときだけ動作し、いずれか一つでも欠落・不正な間は 4 経路とも 503 を返します。手続きの期限 `CLI_LOGIN_LIFETIME_SECONDS` は設計判断に沿って `600`（10 分）を指定し、`CLI_SESSION_LIFETIME_SECONDS` と `WORKLOAD_SESSION_LIFETIME_SECONDS` の本番値は Human が決めます（1 起動 1 セッションの運用であれば一回の作業に足りる短いセッション期間で足りますが、永続セッションを採るかは別判断を要します）。また、これらを設定してペアリングを有効化すると、開始時に `CF-Connecting-IP` と `CF-IPCountry` を `cli_logins` へ保存し始めます。開始元 IP と国を本番で保存してよいか、保存期間や期限切れ手続きを cron の掃除対象に含めるかは、有効期間を本番環境へ設定する前に決定してください。なお、この文書に実際のドメインと Secrets 値は記載しません。
CLI の時間選択には `0012_cli_login_duration.sql` の適用が必要です。既存セッションの期限は移行で変更しません。通常の `cli-pairing`・`github-issuance` ビルドは、`CLI_SESSION_MAX_HOURS` が環境にある場合だけ出力へ含めます。他のモードで CLI ペアリングを有効にしません。上限の引き上げは本人が判断し、既存二設定を上限用に書き換えないでください。

反映担当は `pnpm exec cf secrets-store stores list` で承認済みアカウントの Store ID を確認します。Store がなければ、Human の承認後にダッシュボードの Secrets Store ページで作成します。配布と秘密の登録には Account Secrets Store Edit が必要です。この権限を持つ者は同じアカウントの秘密を変更し、別 Worker にバインドできるため、秘密の受領者の範囲と権限付与を Human が認めてから進めます。

秘密は上表の固定名と `workers` scope で登録します。反映担当だけが name、value、scopes、comment を持つ JSON 配列を、チェックアウト外のメモリ上の一時ファイルに作り、`pnpm exec cf secrets-store secrets create <Store ID> --body @<ファイルのパス>` で渡します。umask 077 と終了時の削除を徹底し、秘密を argv、ビルド環境、Git、成果物、ログに転記しません。**secrets create の dry run は値を平文表示するため、実秘密で実行しません。** 登録後は `pnpm exec cf secrets-store secrets list --store-id <Store ID> --search MITOMEIN_` で名前と scope だけを確認します。

[GitHub App 開発ツール](github-app-manifest.md)の stdout を受領済みなら、`credentials.privateKeyPkcs8Pem` を `MITOMEIN_GITHUB_APP_PRIVATE_KEY` に使えます。開発ツールは Store に登録せず、上記の一時 JSON の作成・登録・削除は反映担当が行います。別途 GitHub が配布する PKCS#1 鍵を使う場合は、登録前に `openssl pkcs8 -topk8 -nocrypt -in <入力ファイル> -out <出力ファイル>` で PKCS#8 に変換します。両ファイルを同じ制限付き一時領域に置き、作業後に削除します。Worker はリクエストごとに Store から値を取得し、キャッシュも旧 Worker secret へのフォールバックもしません。取得失敗や不正な値では該当設定群だけが利用不可となり、対応経路が 503 を返します。

### Console ログインだけを配布するモード

`console-login` モードでは、ビルド担当が次の非秘密の環境変数を渡します。リポジトリ外の設定ファイルを使う場合も、ビルドを起動するプロセスの環境変数として渡してください。値を Git に追加する必要はありません。

| 環境変数 | 配布設定への反映 |
| --- | --- |
| `CLOUDFLARE_ACCOUNT_ID` | ルート成果物の対象アカウント |
| `MITOMEIN_D1_ID` | `DB` の承認済み UUID |
| `MITOMEIN_SECRETS_STORE_ID` | 承認済み Store ID（非秘密）。全 5 モードで必須 |
| `PUBLIC_ORIGIN`、`OIDC_ISSUER`、`OIDC_CLIENT_ID`、`OIDC_HOSTED_DOMAIN`、`OIDC_ALGORITHMS` | 同名の text バインディング |
| `CONSOLE_SESSION_LIFETIME_SECONDS`、`CONSOLE_LOGIN_LIFETIME_SECONDS` | Human が決めた期限の text バインディング |

一つでも空、未設定、前後の空白付きならビルドは失敗します。値の意味や有効範囲は Broker が起動時に検証します。`OIDC_CLIENT_SECRET_STORE` は Store ID と固定の秘密名だけを宣言し、ビルド環境から秘密の値を読みません。署名・CLI・発行用の変数は、このモードでは環境にあっても取り込みません。そのため CLI ペアリングの 4 経路は 503 のままです。

1. ルートで `pnpm run check` を成功させ、Console の静的成果物も作ります。
2. 上表の環境変数を渡して `pnpm --filter @mitomein/broker exec cf build --mode console-login` を実行します。
3. `pnpm run check:deploy --mode console-login` と `pnpm --filter @mitomein/broker exec cf deploy --prebuilt --dry-run --no-provision --mode console-login` を実行します。実秘密や Secrets ファイルは渡しません。
4. `apps/broker/.cloudflare/output/v0/config.json` の accountId と mode、同じ階層の `workers/default/worker.config.json` の D1 UUID、text vars、Secrets Store 宣言、cron、無効な workers.dev と preview を確認します。署名・CLI 用 vars と公開 HTTP 経路がないことも確認し、この成果物と SHA を反映担当へ渡します。

その後に通常モードのビルドや `pnpm run check` を実行すると、成果物はバインディングなしのものに置き換わります。反映前に成果物を再確認します。反映担当は第 3 節で Store へ登録した後、第 5 節の prebuilt deploy に `--mode console-login` を加えます。Human の登録と実 OP でのログイン成功は、このローカル検査とは別に確認します。

### CLI ペアリングも配布するモード

`cli-pairing` は `console-login` の全設定に、次の 5 変数の同名 text バインディングを加えます。各変数は必須で、空、未設定、前後の空白付きならビルドは失敗します。値の条件と本番有効化前の Human 判断は第 3 節に従います。

| 追加の環境変数 | 用途 |
| --- | --- |
| `SIGNATURE_CLOCK_SKEW_SECONDS`、`SIGNATURE_MAX_VALIDITY_SECONDS` | 署名の時刻許容差と最大有効期間 |
| `CLI_LOGIN_LIFETIME_SECONDS`、`CLI_SESSION_LIFETIME_SECONDS`、`WORKLOAD_SESSION_LIFETIME_SECONDS`、任意の `CLI_SESSION_MAX_HOURS` | CLI ペアリングと既定のセッション期間、明示選択の上限 |

1. `pnpm run check` を成功させ、Console 用と追加の環境変数を渡して `pnpm --filter @mitomein/broker exec cf build --mode cli-pairing` を実行します。
2. `pnpm run check:deploy --mode cli-pairing` と `pnpm --filter @mitomein/broker exec cf deploy --prebuilt --dry-run --no-provision --mode cli-pairing` を実行します。ローカル検査は合成値だけを使い、実秘密や Secrets ファイルは渡しません。
3. 前節と同じ成果物を確認します。text vars は計 12 個で、`DB`、`OIDC_CLIENT_SECRET_STORE` の宣言、cron があり、申請・発行用の `APPROVAL_*`、`MAX_GRANT_*`、`PERMIT_*`、`GITHUB_*` と公開 HTTP 経路がないことを確かめます。

このモードは申請・発行用設定を取り込まず、有効な署名で認証した申請・発行経路も 503 のままです。CLI ペアリングには別途、適用済みスキーマと本人 1 人の登録が必要です。ビルドはそれらを作成・変更しません。反映担当は第 5 節の prebuilt deploy に `--mode cli-pairing` を加えます。通常モードの再ビルドで成果物が置き換わる注意は前節と同じです。

### GitHub 本人連携を配布するモード

`github-link` は `console-login` の全設定に必須の `GITHUB_APP_CLIENT_ID` と `GITHUB_APP_CLIENT_SECRET_STORE` を加えます。CLI 用 vars、App 秘密鍵、Webhook Secret、Queue は取り込みません。`console-login` と `cli-pairing` の設定は変わりません。

1. `pnpm run check` を成功させ、Console 用の変数と Client ID を渡して `pnpm --filter @mitomein/broker exec cf build --mode github-link` を実行します。Client secret 本体は渡しません。
2. `pnpm run check:deploy --mode github-link` と `pnpm --filter @mitomein/broker exec cf deploy --prebuilt --dry-run --no-provision --mode github-link` を合成値だけで実行します。
3. 成果物の text vars が計 8 個、Store 宣言が OIDC と GitHub Client secret の 2 個で、`DB` と cron があり、App 秘密鍵・Queue・公開 HTTP 経路がないことを確認します。反映担当は第 5 節の prebuilt deploy に `--mode github-link` を加えます。

Callback URL、Client secret の登録と期待する GitHub user ID の設定は[App 登録手順](github-app-registration.md#3-console-の本人連携と組織連携)に従います。実認可は本人と反映担当が別途確認し、ビルドだけで連携済みとは扱いません。

### GitHub の申請・発行設定も配布するモード

`github-issuance` は `cli-pairing` の全設定に、次の 5 変数の同名 text バインディング、Client secret・App 秘密鍵・Webhook Secret の Store 宣言、Queue producer・consumer を加えます。[Webhook 配布手順](github-webhook.md)に従い、承認済み Queue 名を `MITOMEIN_GITHUB_EVENTS_QUEUE` に渡します。5 変数と Queue 名は必須で、空、未設定、前後の空白付きならビルドは失敗します。値の意味と有効範囲は Broker が検証します。

| 追加の環境変数 | 用途 |
| --- | --- |
| `APPROVAL_DURATION_SECONDS`、`MAX_GRANT_DURATION_SECONDS`、`PERMIT_MAX_ISSUANCES` | Human が決めた承認期間、Grant 期間の上限、Permit の発行上限 |
| `GITHUB_APP_CLIENT_ID`、`GITHUB_APP_SLUG` | Human が選んだ GitHub App の Client ID と URL 上の slug |

1. `pnpm run check` を成功させ、`cli-pairing` 用と上表の環境変数を渡して `pnpm --filter @mitomein/broker exec cf build --mode github-issuance` を実行します。
2. `pnpm run check:deploy --mode github-issuance` と `pnpm --filter @mitomein/broker exec cf deploy --prebuilt --dry-run --no-provision --mode github-issuance` を実行します。ローカル検査には合成値だけを使い、実秘密や Secrets ファイルは渡しません。
3. 前節と同じ成果物を確認します。text vars は計 17 個、Secrets Store 宣言は `OIDC_CLIENT_SECRET_STORE`、`GITHUB_APP_CLIENT_SECRET_STORE`、`GITHUB_APP_PRIVATE_KEY_STORE`、`GITHUB_WEBHOOK_SECRET_STORE` の 4 個で、`DB`、Queue producer・consumer、cron があり、公開 HTTP 経路がないことを確かめます。秘密の値が成果物に含まれないことも確認します。

`GITHUB_TARGETS` は廃止され、ビルドにも Broker にも取り込みません。反映前に既存 Worker の vars に残っていないことを確認します。使っていた環境では、Human が同じ組織・installation の組を承認し、根拠を付けて連携表へ登録してから反映します。未解除の連携と GitHub の実時間の確認は Broker の責務です。

秘密の値はビルド環境から読みません。反映担当だけが第 3 節と Webhook 配布手順で Store へ登録し、第 5 節の prebuilt deploy に `--mode github-issuance` を加えます。通常モードの再ビルドで成果物が置き換わる注意は前節と同じです。

このモードは設定の宣言だけを追加し、GitHub App の作成・インストール、権限の変更、本人・組織の連携、Policy・承認の登録は行いません。実発行の開始には、それぞれの実装と Human が認めた設定・検証が別途必要です。モードを選んだことだけで実環境の完了条件を満たしたとは判定しません。

## 4. PUBLIC_ORIGIN と公開経路

反映担当は Human が選んだ HTTPS オリジンへ Console と Broker API の両方を到達させる経路を、cf の fetch trigger または別の管理元が所有する Worker のカスタムドメインとして設定します。`workersDev: false`、`previewUrls: false` は維持し、到達確認のために別の入口を開きません。Google OAuth クライアントの登録先は、同じオリジンの `/v1/console/callback` と一致させます。GitHub の 2 本の Callback URL と Setup URL は[App 登録手順](github-app-registration.md)に従います。CLI の送信先も同じオリジンです。

`console-login`、`cli-pairing`、`github-link`、`github-org`、`github-issuance` モードには `domains` も fetch trigger も宣言しません。カスタムドメインを別のリポジトリの IaC で管理する場合は、先に Worker を反映し、同じドメインを cf 側に重複宣言しないでください。宣言のない既存カスタムドメインが cf deploy 後も維持されるかはローカル dry run では確認できないため、実環境で別途確認します。

`PUBLIC_ORIGIN` の変数だけでは DNS、証明書、Worker の経路は作られません。選んだ経路と対象ゾーンの権限、静的アセットと API の振り分け、Cookie・Origin の条件を確認します。HSTS はドメイン全体に影響するため、Human が判断するまで追加しません。

## 5. ビルド済み成果物の反映

環境固有値なしの tar は [配布アーカイブ](release-bundle.md)の契約と反映手順を使います。以下は従来の環境別ソースビルドの手順です。ビルド担当は対象コミットで `pnpm run check` を成功させ、成果物と対象 SHA を反映担当に渡します。`pnpm run check:deploy` は既存の `cf deploy --prebuilt --dry-run` を実行するローカル検査であり、リモートへの反映や認証・経路の成功を示すものではありません。環境用設定を加えて作った成果物についても、同じ検査とレビューを行います。

反映担当は、成果物が承認済み UUID の `DB`、非秘密の設定、公開経路、互換性日付と `webcrypto_modern_algorithms` を含むことを確認します。[定期メンテナンス](../design/storage.md#定期メンテナンス)の scheduled trigger `*/5 * * * *` も含めます。HTTP 経路を追加するときに scheduled trigger を置き換えて消さないようにします。

反映担当は `apps/broker` を作業ディレクトリにして、`pnpm exec cf deploy --prebuilt --no-provision --mode <採用したモード>` を実行します。`--no-provision` で意図しないリソースの自動作成を避け、ビルドし直さず検証済み成果物を反映します。成果物、反映された版、実行者と権限、時刻を記録し、秘密そのものは記録しません。

### 旧 Worker secret からの移行

1. 第 3 節で Store に秘密を登録します。旧 Worker secret はまだ削除しません。
2. 配布スクリプトから Secrets ファイルの生成と `--secrets-file` を除き、`MITOMEIN_SECRETS_STORE_ID` を渡して採用モードの build と dry run を行い、検証済み成果物を反映します。Store の参照や権限の検証で deploy が失敗したら、旧版を維持して原因を確認します。
3. `pnpm exec cf workers versions get latest --worker-id mitomein-broker` で新しい `*_STORE` バインディングが `secrets_store_secret` であることを確認します。Google への 302 だけでは秘密を使うトークン交換を検証できないため、Human が実ログインしてコールバックの成功を確認します。GitHub 発行は承認済みの範囲で別途確認します。
4. cf 1.0.0-beta.21 の deploy は既存の Worker secret を保持します。確認完了までは旧成果物を `--secrets-file` なしで再 deploy して戻せます。旧 secret の削除後はこの戻し方を使えません。
5. Human が削除時期を認めた後、`pnpm exec cf workers secrets delete OIDC_CLIENT_SECRET --worker mitomein-broker --force` で旧 secret を削除し、`pnpm exec cf workers secrets list --worker mitomein-broker` で確認します。旧 `GITHUB_APP_PRIVATE_KEY` がある環境では、その発行確認後に同様に削除します。

## 6. 反映後の確認

反映担当は、承認済みの検証範囲内で次を確かめます。実認証・申請・発行の検証は、Human の判断と未接続部分の実装を終えてから行います。

- 同じ HTTPS オリジンの `/`、`/manifest.webmanifest`、`/healthz` に到達できること。healthz の 200 だけでは設定、DB、認証の正常性は分かりません。
- Console の静的応答に CSP と残り三つの[配信ヘッダー](engineering.md#console-の配信ヘッダーの検査)が付き、意図しない公開経路がないこと。
- 設定欠落時（CLI 用の 3 有効期間を含む）の 503、未認証・署名不正の拒否、解決失敗時の Decision failed と Grant 非作成を、それぞれの前提を揃えて区別すること。
- D1 の適用履歴、必要なトリガー、cron の登録と実行結果を確認すること。cron は監査・発行・取り消し記録を削除せず、期限切れの確定と保持期限を過ぎた nonce の掃除後、GitHub App 秘密鍵の Store 宣言があれば Installation の全件同期も行います。本人連携だけの `github-link` は同期しません。
- [完了条件](acceptance.md)に沿い、実行環境、対象 SHA、クライアントの版、権限の前提、結果と未確認範囲を残すこと。秘密、Cookie、認証ヘッダー、トークン本体は記録しません。

## ロールバックと再適用

Worker のコードだけを戻しても D1、Secrets、経路、cron の設定は元に戻りません。前の成果物を再反映する場合は、現スキーマ・設定との互換性と scheduled の副作用を先に確認します。互換性を確認できなければ公開を止め、Human に復旧方法を求めます。新旧コードが混在しても認可根拠を復活させないことが条件です。

マイグレーションの逆適用手順はありません。正常に適用済みのファイルは履歴により再実行されませんが、失敗時は履歴とスキーマを照合してから再適用します。履歴表を消して最初から実行したり、監査や取り消し記録を消して整合させたりしません。修正は新しい番号の前進マイグレーションとして検証します。

D1 の過去時点への復元は、取り消した根拠や使用済み nonce まで過去に戻すおそれがあります。単なるコードの切り戻しとは分け、失効・再送防止の整合を回復する判断と手順を Human が認めるまで行いません。Secrets の交換と公開経路の戻し方も、実環境で別途確認します。

## オフラインで確認した範囲

2026-12-19 に Secrets Store 移行を Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf 1.0.0-beta.21 で検証しました。当時の 3 モードの build と prebuilt dry run が合成値だけで成功し、成果物の Store バインディングは順に 1、1、2 個、旧 secret 宣言は 0 個で、秘密のダミー値を含みませんでした。Miniflare/workerd では未登録・削除・不正 PEM の拒否、登録後の有効化、旧値の不使用を確認しました。`pnpm run check` も成功しましたが、指定 Node.js 24.24.0 との差は残ります。

同日の `65d4641a64e7956a354c5cc9df2ecb09bdc27bcd` のレビューでは、cf 1.0.0-beta.21 のローカル検査で合成値だけを使い、`console-login`、`cli-pairing`、`github-link`、`github-issuance` の build と prebuilt dry run が成功しました。成果物の Store 宣言は順に 1、1、2、4 個で、秘密のダミー値を含みませんでした。この検証では実秘密の取得、リモートの登録・反映・旧 secret 削除を行っていません。実アカウントの権限、Store の参照、実ログイン・GitHub 発行、移行時の切り戻しは Human が認めた実環境で別途確認します。

2026-12-13 に基点 `ff40850a540e980c53312975719a263d912debb9475a29939c9a052d39f75d16` 上で確認しました。環境は Linux x64、Node.js 26.12.1、pnpm 11.25.0、cf 1.0.0-beta.21 です。D1 の create・migrations list/apply・raw と prebuilt deploy のヘルプで、本文の引数・オプションを確認しました。

ルートから `pnpm exec cf d1 migrations apply <合成UUID> --dir apps/broker/src/store/migrations --local --persist-to .cf/runbook-state` を実行し、0001〜0005 の全五件が成功しました。同じ引数の `migrations list` は空、再度の `migrations apply` も空で、再適用されませんでした。この状態は本番と分離した使い捨てデータです。
同じ UUID とローカル指定で `pnpm exec cf d1 raw` の `--sql` に既存ハーネスの `schemaQuery` を渡し、別のローカル D1 に `test/support/migrations.ts` の `applyD1Migrations` で適用したスキーマと比較しました。CLI だけが追加する `d1_migrations` を除き、表・索引・トリガーの名前、種別、SQL の全 65 オブジェクトが一致しました。ハーネスと同じ Miniflare 5.20261019.2-beta、workerd 1.20261019.1 を使い、外向き通信を拒否しています。

同じ環境で `pnpm run check` が成功し、37 ファイル・3098 テスト、Rust のフォーマット・Clippy・テスト・ビルド、CLI/workerd 検査、配布物のビルドと dry run を通過しました。さらに `pnpm --filter @mitomein/broker exec cf deploy --prebuilt --dry-run --no-provision` が成功し、boolean オプションの無効化も確認しました。出力の `worker.config.json` に scheduled trigger が残ることも確認しています。

ヘルプと dry run の確認は実アカウントの権限や API の成功を保証しません。指定版 Node.js、リモート D1/Workers、Secrets の反映、DNS・証明書・経路、cron の配信、実 OP/GitHub、復旧手順は未確認です。
