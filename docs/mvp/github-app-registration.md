# GitHub App の登録と接続確認

[MVP](README.md) · [GitHub での委譲](github.md) · [配布設定](deploy.md) · [完了条件](acceptance.md)

この手順は [Issue #26](https://github.com/ojilab-cloud/mitomein/issues/26) の登録準備用です。Human が所有者、公開範囲、権限、秘密の受領者と操作時期を認めてから、担当者がブラウザ、または [manifest 対応の開発ツール](github-app-manifest.md) で登録します。この文書の追加では App の登録、秘密の生成・登録、インストール、配布、実通信を行っていません。

## 現在の実装と本人認可の区別

現在の [GitHub 連携](github.md)は App JWT と Installation Access Token を使います。トークン自体は個人の権限を引き継がないため、Broker が本人の現在の Organization owner 権限、Installation、Policy、申請の上限を別々に確認します。App の登録だけでは認可も委譲も成立しません。[Issue #27](https://github.com/ojilab-cloud/mitomein/issues/27) の Scoped User Access Token の実測は別の検討であり、この改訂では発行方式を置き換えません。

Console からの GitHub 本人連携とその解除、組織の連携・解除は実装済みです。本人連携と組織の新規連携・再連携には GitHub の Web 認可を使い、本人連携と自分が作成した組織連携の解除には使いません。取得した User Access Token はその場で個別失効を試み、保存しません。本人連携は GitHub 上の個人権限を Workload に渡すものではありません。Webhook と定期検出の実配布は[Webhook 配布手順](github-webhook.md)に従います。ローカル検証の成功と、実 GitHub での認可・検出の成功は区別します。

## 1. Human が登録前に決める項目

| 判断 | 記入欄と条件 |
| --- | --- |
| App の所有者 | 〈管理する Organization〉。組織の owner または App 管理権限を持つ担当者が操作する |
| 最初のインストール先 | 〈管理下のテスト用 Organization〉。所有者と同じかを確認する |
| 公開範囲 | 〈Only on this account / Any account〉。下記の条件から選ぶ |
| テスト対象 | 〈選択する private repository〉と〈選択外の比較用 private repository〉。秘密のない検証用データを使う |
| 権限上限 | 〈検証する操作と必要な権限〉。最初は次節の読み取り構成を候補とし、追加は別途承認する |
| 秘密と接続確認 | 〈鍵の生成・保管・失効の担当〉、〈Secrets Store の受領者〉、〈確認環境と実施時期〉 |

[公開範囲の仕様](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private)では、`Only on this account` は所有アカウントにしかインストールできません。同一 Organization 内だけの試験ならこの範囲にできます。所有者と別のテスト組織や将来の複数組織へ同じ App を入れるには `Any account` が必要です。これは公開 App となる判断なので、将来の予定だけで自動的に選びません。Marketplace への掲載は不要です。

公開 App を第三者がインストールしても Mitomein の許可にはなりません。Human が認めた組織 ID と installation ID の明示的な連携を D1 に保存する必要があります。App の所有者、インストール先、Mitomein が信頼する組織を区別します。

## 2. ブラウザの登録フォーム用テンプレート

manifest でも登録できます。[開発ツールによる登録手順](github-app-manifest.md)の読み取り構成の入力要件、SSH 転送、stdout の受領と復旧に従います。開発ツールは保存先に依存せず、秘密の保存は承認済みの後段操作で行います。以下の表はどちらの方法でも照合する設定です。

[公式の登録手順](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app)に従い、所有 Organization の Settings → Developer settings → GitHub Apps → New GitHub App を開きます。以下の山括弧は未決の入力欄であり、そのまま登録する値ではありません。

| フォームの項目 | 入力値・設定 |
| --- | --- |
| GitHub App name | 〈Human が選んだ識別名〉。GitHub 全体で一意、34 文字以内。試験用と分かる名前にする |
| Description | `Mitomein の GitHub 権限委譲を検証するための App。` |
| Homepage URL | `https://github.com/ojilab-cloud/mitomein`。公開リポジトリを使い、未配布の Console URL を稼働済みとして登録しない |
| Callback URL | 本人連携は `https://<Console のオリジン>/v1/console/github/callback`、組織の新規連携・再連携は同じオリジンの `/v1/console/github/bindings/callback`。両方を登録し、wildcard matching は無効にする |
| Expire user authorization tokens | 表示される場合は有効のままにする。無期限化しない |
| Request user authorization (OAuth) during installation | 無効。インストールと本人認可を分ける |
| Enable Device Flow | 初期登録では無効。#27 で Device Flow の利用を Human が認めた場合だけ有効化する |
| Setup URL | `https://<Console のオリジン>/`。戻り先の `installation_id` は信頼せず、Console も Broker も使用しない |
| Redirect on update | 無効 |
| Webhook — Active | 無効。架空の Webhook URL は登録しない |
| Webhook URL / Webhook secret | 空欄。Webhook 用の秘密もこの段階では生成しない |
| Subscribe to events | 追加購読なし。Webhook 無効のためイベント受信を前提にしない |
| Where can this GitHub App be installed? | 第 1 節で Human が選んだ値 |

### 最初の接続確認に使う権限

[権限の選び方](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app)と [REST API の権限表](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps)を照合します。登録権限は App 全体の上限であり、申請ごとに渡す権限ではありません。

| 権限分類 | 初期候補 |
| --- | --- |
| Repository permissions — Metadata | Read-only（GitHub が必須とする基本情報） |
| Repository permissions — Contents | Read-only。private repository のコード参照・Git HTTPS の読み取りを試す場合に限る |
| その他の Repository permissions | No access |
| Organization permissions — Members | 組織連携を行う運用構成では Read-only（`members: read`）。App JWT だけの接続確認では No access |
| その他の Organization permissions | No access |
| Account permissions | すべて No access。本人認可のためだけにメールやプロフィールの追加権限を付けない |

App JWT で installation を確認するだけなら Contents の権限は不要です。#27 の Git HTTPS・gh での参照試験を同じ App で行う場合は、Contents: Read-only を Human が認めてから選びます。Push 等の書き込み試験は追加承認まで行いません。

[権限ごとの承認方針](permissions.md)に載っている全権限を一括で有効化しません。通常の Push・マージなら Contents、PR 操作なら Pull requests、Issue 操作なら Issues、既存 Workflow の実行なら Actions の必要レベルを個別に確認します。Checks・Commit statuses は読み取りのみです。Workflows の書き込み、Administration、Members の書き込み、Secrets、Webhooks、Runner 管理は初期構成に含めません。必要になったら付随する操作も審査し、権限変更とインストール先の承認を行います。

作成前に表の設定と実画面を照合し、Human の決定と異なる場合は中止します。`Create GitHub App` 後も編集画面で保存された設定を再確認します。

## 3. Console の本人連携と組織連携

以下は Human の承認後に本人と反映担当が行う実環境の操作です。Console は既存の HTTPS オリジンを使い、Google 用の `/v1/console/callback` を GitHub に登録しません。App のインストールは本人連携には不要です。

1. 第 2 節の Callback URL を登録します。本人連携だけなら 1 本目だけで足ります。組織連携では 2 本目と Setup URL も設定します。インストール時の OAuth は無効のままにします。
2. App 設定で Client secret を生成し、承認済みの受領者が[Secrets 登録手順](deploy.md#3-vars-と-secrets-の準備)に従って `MITOMEIN_GITHUB_APP_CLIENT_SECRET` として登録します。値をビルド環境や成果物へ渡しません。
3. `GITHUB_APP_CLIENT_ID` を設定し、`github-link` モードでビルド・ローカル検査・反映を行います。Console の「GitHub」から「連携」で認可し、未登録ページに表示された `id` と `login` を本人が確認します。
4. 管理者が Human と不変の GitHub user ID の対応を承認し、`github_accounts` の `human_id` と `expected_github_user_id` に登録します。再度認可し、Console の連携済み ID、`github_identity_linked` 監査、試行の `token_revocation = revoked` を確認します。不一致は拒否されることも確認します。
5. 組織連携では、Human が `members: read` の追加を認めた上で、App 所有者が Permissions & events の Organization permissions → Members を Read-only に設定します。既存 Installation では導入先組織の owner が追加権限を承認し、App 定義と承認済み Installation の両方に反映されたことを確認します。[開発ツールの `plan`・`apply`・`approval`](../../tools/github-app/README.md#定義の差分適用承認確認)でも二層を照合できます。App 定義の保存だけで承認済みとは扱いません。
6. App 秘密鍵、Webhook、Queue を準備し、`GITHUB_APP_SLUG` に App の URL 上の slug を設定して [`github-org`](deploy-github-org.md) モードを検査・反映します。CLI・申請・発行も有効にする場合だけ `github-issuance` を使います。「インストール」から承認済み組織に App を入れ、Console に戻って検出を待ちます。既存 Installation も同じ一覧に表示されます。
7. 本人連携済みの Human が「組織を連携」を開き、有効な候補の「連携」を押して新たに GitHub で認可します。Broker は本人 ID の一致と対象組織の active な admin membership を確認します。Members の読み取り権限を追加しても、操作者の admin 確認は省略しません。連携済み表示、`github_installation_bound` 監査、試行の失効結果を確認します。
8. 自分が作成した組織の「解除」を押します。GitHub 再認可や画面遷移なしで解除され、通常一覧から外れることを確認します。再読込後も非表示で、「組織を連携」を開くと有効な Installation から再連携できること、他人の連携や古い binding ID では解除できないことを確認します。成功時は `github_installation_unbound` と操作者・時刻が残り、以後の申請・発行が止まります。発行済みトークンの失効とは別の操作です。
9. 本人連携も解除する場合は、本人欄の「解除」を押します。組織連携の解除との順序は問いません。GitHub 認可へ遷移せず未連携になり、`github_identity_unlinked` と操作者・時刻が記録されることを確認します。本人欄は見出し、未連携、連携ボタンだけとなり、期待 ID は再読込後も表示しません。既存の組織連携・委譲・Grant は変わりません。再連携には本人欄の「連携」から新しい GitHub OAuth で期待 ID の一致を確認します。

本番運用では、`members: read` がない状態で対象組織を検出できず、追加権限の承認後に admin による組織連携が成功したと報告されています。上記はこの結果に基づく運用上の設定であり、GitHub API 一般で Members 権限が必須だと断定するものではありません。検出と本人の admin 確認は別に確認し、対象が表示されない場合は App 定義、Installation の承認済み権限、[Webhook と同期](github-webhook.md)の状態を照合します。表示や設定の一致だけで連携成功とは扱いません。

App に Members の読み取りを追加しても、Workload への委譲可能範囲は広がりません。委譲には従来どおり Human の委譲権限と申請ごとの評価が必要であり、Members の読み取りも[個別承認の対象](permissions.md#個別承認が必要な作業)です。

新規インストールと既存 Installation の連携方法は同じです。検出は Webhook と 5 分ごとの同期に任せ、インストールや Setup URL への復帰だけで連携を成立させません。本人連携・組織連携は委譲権限、Policy、Grant を作りません。失効結果が `unknown` なら失効済みと扱わず、各結果と実環境で未確認の範囲を記録します。

## 4. #27 の本人認可へ進む条件

[User Access Token の公式仕様](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app)では、利用範囲は本人と App の両方が持つ権限・対象の共通部分です。インストールした組織管理者一人の認可で他の利用者全員を認可したとは扱いません。

#27 の担当者は検証用クライアントと認可方式を Human に確認します。Device Flow を選ぶ場合は `Enable Device Flow` だけを変更し、本人が GitHub の確認画面で認可します。親となる User Access Token の取得だけなら、この方式では Callback URL と Client secret は不要です。Web フローを選ぶ場合は、認可応答を安全に処理する検証用クライアントを用意し、その実在する Callback URL と Client secret の保管先を承認してから登録します。Broker に存在しない URL は入力しません。

Scoped User Access Token の発行は別の [Create a scoped access token API](https://docs.github.com/en/rest/apps/apps#create-a-scoped-access-token)です。非 scoped の親 User Access Token に加え、Client ID と Client secret による Basic 認証を必要とします。Device Flow を選んでも、この段階には Client secret が必要です。#27 の実施前に Human が秘密の受領者と保管先を認め、担当者が App 設定で生成します。Console の本人連携用秘密と検証クライアントの受領者・保管先を区別し、検証用の安全な保管方法を決めるまで発行を始めません。対象の組織 ID、リポジトリ ID の一覧、権限を明示し、応答と実操作の双方で制限を確認します。

`Expire user authorization tokens` は有効に保ちます。通常の User Access Token は既定 8 時間、refresh token は 6 か月ですが、Scoped User Access Token の期限・更新・個別失効を同じものと推定せず、#27 で実測します。通常の発行における `repository_id` は、本人または App がアクセスできない対象を指定すると無視される仕様です。パラメーターの指定だけで対象制限が成立したと判断しません。

検証では本人・App・申請のいずれかで許されない操作、選択外の private repository、同名再作成、権限剥奪、親トークン更新と個別失効を確認します。既存の Git credential helper、SSH 鍵、`gh auth login` の保存情報を参照しない環境を使います。この実測が済むまで、既存の認証の撤去や本番への方式採用には進みません。

## 5. 手動インストールと接続確認

以下は承認後に担当者が行う実環境の操作です。ブラウザ操作だけで完結する部分と、秘密を扱う接続試験を分けます。

1. App 設定の Install App から承認済みのテスト組織を選びます。[インストールの公式手順](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app)に従い、`Only select repositories` でテスト対象だけを指定します。`All repositories` は選びません。提示された権限と所有者を照合してインストールします。
2. 組織の Installed GitHub Apps で選択リポジトリと権限を再確認します。Setup URL への復帰だけでは検出・連携は完了しません。管理者が組織 ID・正式な組織名・installation ID・リポジトリ ID と正式名を別のアクセス制限された作業記録に控えます。名前から ID を推測しません。
3. 秘密の受領者の承認後、App 設定で秘密鍵を生成します。manifest CLI で作成した場合は、受領 JSON の `credentials.privateKeyPkcs8Pem` をそのまま使えるため、別の鍵の生成・変換は不要です。手動で取得した PKCS#1 鍵は、[配布手順の Secrets 節](deploy.md#3-vars-と-secrets-の準備)に従って制限された一時領域で PKCS#8 PEM に変換します。いずれの方法でも `MITOMEIN_GITHUB_APP_PRIVATE_KEY` として Secrets Store に登録します。Broker は RSA 2048 ビット以上を要求します。鍵のダウンロード、変換前後のファイル、不要鍵の削除は担当者が管理します。
4. App の Client ID を `GITHUB_APP_CLIENT_ID` に対応付けます。App ID・Client secret・installation ID と取り違えません。App JWT だけなら Client secret は不要です。Console の本人連携と組織の新規連携・再連携では第 3 節の Client secret を使います。解除には使いません。
5. [開発ツールの `status`](github-app-manifest.md#4-インストールと読み取り専用の接続確認)は Broker と同じ JWT 条件で `GET /app` と installation 一覧を照会します。Installation Access Token は発行せず、リポジトリごとのアクセス可否も確定しません。[App JWT の公式仕様](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app)に従った認証で、[installation 一覧](https://docs.github.com/en/rest/apps/apps#list-installations-for-the-authenticated-app)と `GET /app/installations/{installationId}` の応答を確認します。期待する組織の ID・種別 Organization、installation ID、停止状態、権限と選択範囲を照合します。既存 Broker と同じ JWT ヘッダー・時刻条件でも GitHub が受理するかを別途確かめ、互換性を未検証のまま完了にしません。
6. Installation の確認だけではリポジトリごとのアクセス可否は確定しません。選択外の private repository ID の発行拒否は、別途承認された発行試験で確認します。認証エラー、リダイレクト、不一致、通信失敗を成功扱いせず、追加トークンの発行や個人資格情報へのフォールバックで回避しません。
7. 確認結果を基に、本人連携済みの組織管理者が第 3 節の Console の連携操作を行います。[D1 の連携表](deploy.md#3-vars-と-secrets-の準備)はその判断を保存します。インストールを検出しただけで組織との連携や委譲を許可しません。現在の発行方式の配布を行う場合も、[配布手順](deploy.md)の入口・設定・失効担当の承認を別途満たします。

App JWT を使った確認では Installation Access Token の発行は不要です。発行・引き渡し・失効の確認へ進む場合は、別に承認された範囲でトークンを発行し、実効権限、リポジトリ ID 集合と全所有者 ID、期限を照合します。#26 の接続確認と、#27 の本人権限の検証結果を混同しません。

## 6. Webhook がない間の変更対応と記録

Webhook が無効な間、アンインストール、停止、リポジトリ選択・権限の変更、本人認可の取り消しを受信済みとは扱いません。現在の Broker は申請時・発行時に未解除の連携と installation の組織 ID・停止・権限を再確認し、発行応答のリポジトリ ID 集合と全所有者 ID を照合します。イベントによる同期や Scoped User Access Token の失効保証を提供するものではありません。

変更を行った管理者は、利用を止める必要がある範囲を判断し、担当者がインストール設定と D1 の連携を照合します。Console での組織の再連携には、新しい GitHub OAuth による本人と組織 admin の確認が必要です。自分が作成した連携の解除には現在の Console セッションを使い、GitHub 再認可は行いません。名前の変更だけで連携は変えません。移管・再インストールで ID が変わった場合は新しい申請が必要です。既存の発行済みトークンの失効結果は新規発行の停止と別に確認します。Webhook を有効にする際は、[配布手順](github-webhook.md)で受信経路、Queue、秘密の保管を準備してから URL と secret を設定します。追加のイベント購読は不要です。

作業記録には実行環境、対象コミット、担当、Human が認めた設定、確認項目ごとの成功・拒否・未確認、後片付けと残課題を残します。環境固有の App 名・URL・各 ID・組織名・リポジトリ名を含む記録はアクセス制限先に保存し、公開 Issue・PR・Git には一般化した結果だけを書きます。秘密鍵、JWT、Client secret、認可コード、User/Installation/refresh token、Cookie、認証ヘッダー本体は、記録やスクリーンショットにも残しません。

この手順で対応する受け入れ条件は、[完了条件](acceptance.md)の「未連携の組織・installation から発行しない」「委譲していないリポジトリと権限を拒否する」「秘密情報を記録しない」です。文書と設定の検査だけでは実環境の条件を達成したことにしません。
