# 開発ツールによる GitHub App の登録

[MVP](README.md) · [登録と接続確認](github-app-registration.md) · [Secrets の登録](deploy.md#3-vars-と-secrets-の準備)

`mitomein-github-app create` は manifest をブラウザから GitHub に送り、認可コードを交換した結果を stdout の JSON として返します。CLI は保存先に依存せず、1Password、Secrets Store、退避ファイルには書きません。所有者、公開範囲、権限、秘密の受領者と実行時期は、[登録前の Human の判断](github-app-registration.md#1-human-が登録前に決める項目)で確定します。このコマンドは Broker のログインや組織連携を成立させません。

GitHub App の管理は [独立した開発ツール](../../tools/README.md)として提供します。`cargo build --locked -p mitomein-github-app` でビルドし、生成したバイナリを PATH の通った場所に配置します。Workload 用の `mitomein` に `github` サブコマンドや互換エイリアスはありません。

## 1. 読み取り構成の manifest

以下は公開情報だけを持つ入力 JSON です。`name` は Human が選んだ一意の名前に置き換えます。非公開 App を所有 Organization 内だけに導入し、Contents の読み取りと Console の組織連携を行う運用構成の例であり、その権限の承認を代替しません。

```json
{
  "name": "human-selected-test-app",
  "url": "https://github.com/ojilab-cloud/mitomein",
  "description": "Mitomein の GitHub 権限委譲を検証するための App。",
  "public": false,
  "request_oauth_on_install": false,
  "setup_on_update": false,
  "default_events": [],
  "default_permissions": { "metadata": "read", "contents": "read", "members": "read" }
}
```

`members: read` は[本番の組織連携の結果に基づく運用設定](github-app-registration.md#3-console-の本人連携と組織連携)であり、GitHub API 一般の必須要件を示しません。App JWT の接続確認と Contents の読み取りだけを試す場合は `members` を除きます。既存 App を変更する場合は、この宣言に合わせた App 定義の変更と導入先組織の追加権限承認を分け、[`plan`・`apply`・`approval`](../../tools/github-app/README.md#定義の差分適用承認確認)でそれぞれ照合します。

この例は Webhook と OAuth callback を設定しません。[ブラウザ登録の初期構成](github-app-registration.md#2-ブラウザの登録フォーム用テンプレート)と同じく、Webhook を配布済みとは扱いません。本人連携・組織連携を有効にする前に実在する Console の 2 本の `callback_urls` と `setup_url` を追加します。Webhook の URL・有効化と秘密の受領者は[Webhook 配布手順](github-webhook.md)に従って別途決めます。作成後に `Expire user authorization tokens` が有効、`Enable Device Flow` が無効であることを App 設定画面で確認します。

入力は最大 64 KiB の JSON オブジェクトで、`name` と `url` が必須です。上記のキーのほか、`hook_attributes`、`callback_urls`、`setup_url` を受理します。未知のキー、CLI が挿入する `redirect_url`、型違い、11 個以上の callback は拒否します。権限値は `read`・`write`・`admin` に限り、権限名の有効性は GitHub が判定します。YAML は扱いません。

## 2. SSH 先での作成と stdout の受領

CLI の実行前に、手元の PC から `ssh -L 47823:127.0.0.1:47823 <SSH先>` で接続します。手元と SSH 先で同じポートを使い、転送は loopback のみに限定します。既存の SSH 接続を使う場合は、別の端末で `ssh -N -L 47823:127.0.0.1:47823 <SSH先>` を起動できます。

SSH 先では、Human が承認した manifest ファイルを指定して `mitomein-github-app create --org <所有Organization> --manifest <JSONファイル>` を実行します。stdout が端末、閉じた状態、または `/dev/null` の場合は、待ち受け・通信前に終了コード 2 で拒否します。秘密を画面に表示するための上書きフラグはありません。

推奨する受け取り方は、アクセス制限された一時ファイルへのリダイレクトです。`XDG_RUNTIME_DIR` が当人所有の安全な一時領域であることを確認し、未使用のファイル名を選んで `(umask 077; set -o noclobber; mitomein-github-app create --org <所有Organization> --manifest <JSONファイル> > "$XDG_RUNTIME_DIR/app.json")` を実行します。既存ファイルを上書きせず、終了コードを確認してから後段へ渡します。CLI 自身がこの保存を行うわけではありません。同一 UID のプロセスによる読み取りは防げません。

stderr に `Forward:`、`Open:`、`Expires:` が出ます。手元の PC で `Open:` の URL を開き、開始ページのボタンから GitHub の作成画面へ進みます。開始ページは JavaScript を使わず、manifest を GitHub に form POST します。所有者・設定を照合して作成を認めるのは Human です。認可コードと state は loopback の callback に返り、CLI がコードを GitHub API と交換します。案内をログや公開作業記録に転記しません。

転送が切れて callback を開けない場合は、ブラウザのアドレス欄の callback URL を CLI の端末へ貼り付けます。stdin が端末の場合だけ受け付け、通常の callback と同じ state 検証を行います。別の HTTP 公開サーバーで受ける機能や、スマートフォンだけで作成する経路は設けません。

| オプション | 既定値・用途 |
| --- | --- |
| `--port` | `47823`。変更時は SSH 転送も同じポートにする。0 は不可 |
| `--wait-seconds` | `900`。callback の待機上限 |
| `--trust-anchors` | `/etc/ssl/certs/ca-certificates.crt`。明示した PEM を信頼の起点にする |
| `--github-api-origin` | `https://api.github.com`。別オリジンの指定はオフライン試験用 |

## 3. 出力 JSON と任意の保存先

成功時の stdout は `version: 1` の単一行 JSON と末尾改行だけです。案内と診断は stderr に分離します。`credentials` を削除した情報にも環境固有の名前や ID が含まれるため、公開前に確認します。

| キー | 内容 |
| --- | --- |
| `organization` | 指定した所有 Organization |
| `app` | `id`、`slug`、`name`、`nodeId`、`clientId`、`htmlUrl`、`ownerId`、`ownerLogin`、`permissions`、`events`、`createdAt` |
| `installUrl` | App のインストール先 URL |
| `credentials` | `clientSecret`、`webhookSecret`、`privateKeyPem`、`privateKeyPkcs8Pem`。Webhook secret が GitHub で null なら null |

秘密は `credentials` 配下だけにあります。`privateKeyPem` は GitHub の PKCS#1 PEM、`privateKeyPkcs8Pem` は同じ鍵の PKCS#8 PEM です。所有者が指定組織と一致しない場合や鍵を変換できない場合は秘密を出力しません。権限差分の診断 `Permissions differ:` にはキー名だけを出します。GitHub が `metadata` を補う場合もあるため、診断だけで失敗にはしません。

保存先は後段で選びます。CLI は次の操作を自動実行せず、これらは CLI の試験対象でもありません。

- ファイルで受けた後に `jq 'del(.credentials)' "$XDG_RUNTIME_DIR/app.json"` で秘密以外を取り出せます。秘密全体を表示する `cat`、シェルのトレース、argv への秘密の展開は避けます。
- 1Password を選ぶ場合は、`jq` で承認済みの item テンプレートに必要な `credentials` の値を concealed フィールドとして設定し、`opw item create --vault <承認済みvault> --format json -` の stdin へ渡します。作成結果も秘密を含み得るため stdout は `/dev/null` または制限された受領先へ向けます。ブリッジの利用と承認は保存担当が準備し、VM のファイルパスを Windows 側の入力パスとして渡しません。
- Secrets Store を選ぶ場合は、[Secrets の登録手順](deploy.md#3-vars-と-secrets-の準備)の制限付き一時 JSON に、`privateKeyPkcs8Pem` を `MITOMEIN_GITHUB_APP_PRIVATE_KEY`、`clientSecret` を `MITOMEIN_GITHUB_APP_CLIENT_SECRET` として渡します。Webhook secret が非 null で有効化も承認済みなら、Webhook 手順に従って登録します。値は argv やビルド環境へ渡しません。

パイプへ直接渡す場合は `set -o pipefail` を使い、下流の終了コードも確認します。下流が JSON を読み切った後に失敗しても CLI は検知できず、0 で終了する場合があります。このため、まず制限付きファイルで受ける方法を推奨します。保存・接続確認後は担当者が一時ファイルを削除します。CLI は退避や保存の再試行をしません。

## 4. インストールと読み取り専用の接続確認

`mitomein-github-app install-url --app <slug>` は通信も秘密も使わず、`version` と `installUrl` を持つ JSON を返します。その URL で承認済みの組織と `Only select repositories` を選びます。URL の発行だけではインストールも Mitomein の組織連携も成立しません。

`mitomein-github-app status --org <導入先Organization> < "$XDG_RUNTIME_DIR/app.json"` は stdin の作成結果で App JWT を署名し、`GET /app` と installation 一覧を照会します。PKCS#1 または PKCS#8 PEM だけを stdin に渡す場合は `--client-id <ClientID>` が必須です。JSON の Client ID と明示値の不一致、端末からの鍵の手入力、64 KiB 超の入力は拒否します。`--trust-anchors` と試験用 `--github-api-origin` の指定も可能です。

JWT は Broker と同じ RS256、`iat = now - 60`、`exp = now + 540`、Client ID の `iss` です。stdout は `version`、`organization`、`app`（`id`・`slug`・`clientId`・`ownerLogin`）、`installation` の JSON で、秘密は含みません。対象 installation がなければ `installation: null` で成功します。一覧は 100 件ずつ最大 10 ページです。

`status` は Installation Access Token を発行せず、選択リポジトリごとのアクセス可否も確定しません。組織 ID、停止状態、権限と選択範囲の照合、Console での明示的な組織連携は[登録手順](github-app-registration.md#5-手動インストールと接続確認)に従います。

## 5. 失敗時の復旧

| 終了コード・状況 | 対応 |
| --- | --- |
| 2 | 使用法、manifest、端末への秘密出力・端末からの鍵入力、CA、bind を確認する。作成の交換前に拒否する |
| 3：待機期限 | 待機を終了する。ブラウザの作成操作後なら GitHub 設定で App の有無を確認してから再実行する |
| 3：交換失敗・応答喪失・所有者不一致・鍵変換失敗 | App が存在する可能性がある。GitHub の App 設定を確認し、不要なら削除して再実行する |
| 5：stdout 書き込み失敗 | App は作成済みで秘密を受け取れなかった可能性がある。`Recover:` の URL から設定を確認する |
| 下流の保存失敗 | CLI が 0 でも保存成功とは限らない。受領ファイルの有無を確認し、秘密を失ったら GitHub 側で復旧する |
| `status` の 401 | Client ID と鍵の対応、端末の時刻を確認する。別の個人資格情報へフォールバックしない |

秘密を失った App を残す場合は、設定画面で秘密鍵・Client secret を生成し直し、Webhook secret を使う構成なら設定し直します。古い秘密の失効・削除も担当者が確認します。CLI は秘密を再表示せず、自動退避ファイルも作りません。発行応答を失った後の 404・422 は発行済みの可能性として扱います。認可コードの手動再交換で復旧を試みません。

## 6. オフライン検査と実環境の未確認事項

`pnpm run test:github-app-tool` は実 Rust バイナリ、loopback TLS と試験用 CA、生成した RSA 鍵、合成 GitHub 応答だけを使います。開始ページの form と HTML エスケープ、CSP・no-store、Host・state の拒否、交換のヘッダーと認証なし POST、単一 JSON 出力、PKCS#8 の Node での読み込み、JWT の公開鍵検証、PEM/JSON 入力、未インストール、401、所有者不一致、不信 CA、擬似端末での入出力拒否、閉じた stdout と `/dev/null` への出力拒否、資格情報の非保存を検査します。`script` がなければ失敗させ、端末試験をスキップしません。`pnpm run check` にも含みます。

この検査は実 GitHub、実秘密、リモートの保存先、SSH、実ブラウザを使いません。GitHub が loopback の `redirect_url` と JavaScript なしの form POST を受理すること、App が作られる時点、Webhook 未設定時の応答、OS の CA による実 GitHub への接続、実 SSH 転送と貼り付け救済は未確認です。[完了条件](acceptance.md)の秘密非記録と対象外拒否に向けたオフライン証拠であり、Issue #26 の実環境の接続確認や MVP 完了を意味しません。
