# GitHub の仕様と挙動

[外部知識](README.md)

Mitomein が設計の前提にする GitHub の仕様を、判断に使う対象ごとにまとめる。Mitomein が何を保証するかは [GitHub での委譲の要件](../requirements/github/index.html)と [GitHub 連携の契約](../contracts/github/index.html)が定める。

## 根拠の読み方

各項目は移行元の文書が示した公式文書を出典とする。移行元は出典を確認した日付を記録していない。確認日の欄には、記録がある場合だけ日付を書き、ない場合は「記録なし」と書く。次の表は移行元の最終変更日を示す。最終変更日は確認日の代わりにならない。

| 移行元（`9fa28f6` 時点） | 最終変更 |
| --- | --- |
| `docs/mvp/github.md` | 2026-12-27（`a324739`） |
| `docs/mvp/github-app-registration.md` | 2026-12-27（`560bccc`） |
| `docs/mvp/github-app-manifest.md` | 2026-12-27（`560bccc`） |
| `docs/mvp/github-webhook.md` | 2026-12-20（`b8589fc`） |
| `tools/github-app/README.md` | 2026-12-21（`45a4338`） |

出典のリンクがない項目は、移行元が出典を示さずに記した内容である。実環境での観測は[観測記録](../evidence/github/members-read.md)に分ける。

<a id="installation-access-token"></a>

## Installation Access Token

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 操作主体 | GitHub が認証する操作主体は App の Bot である | [Authenticating as a GitHub App installation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) | 記録なし |
| 個人の権限 | トークンには開発者個人の GitHub 上の権限が反映されない | [Best practices for creating a GitHub App](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app) | 記録なし |
| 発行範囲の省略 | 発行時に対象リポジトリや権限を省略すると、App のインストールに認められた全範囲に広がり得る | [Generating an installation access token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app) | 記録なし |
| 期限 | 発行から 1 時間。発行時にこれより短い任意の期限を指定できない | 同上 | 記録なし |
| 早期失効 | 発行済みのトークン自身を使って失効を要求できる | [Revoke an installation access token](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token) | 記録なし |
| 利用回数 | トークンに API 呼び出し回数の上限を設定できない | 出典の記載なし | 記録なし |
| 操作の範囲 | 対象リポジトリと GitHub の権限単位に従う。申告された目的や単一の操作に固定できない | 出典の記載なし | 記録なし |
| Git での利用 | HTTPS の Git 認証に使える | [Authenticating as a GitHub App installation](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) | 記録なし |

<a id="app-jwt"></a>

## App JWT

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 署名方式 | GitHub は App の JWT 署名に RS256 を要求する | [Generating a JSON Web Token (JWT) for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app) | 記録なし |
| installation の照会 | App JWT で installation の一覧と個別の installation を読める | [List installations for the authenticated app](https://docs.github.com/en/rest/apps/apps#list-installations-for-the-authenticated-app) | 記録なし |

Broker と開発ツールが付ける JWT ヘッダーと時刻条件を実 GitHub が受理するかは、外部知識としては未確認である。確認の条件は[接続確認の判定基準](../verification/github/index.html#connection-check)が定める。

<a id="app-registration"></a>

## App の登録と公開範囲

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 登録の入口 | 所有 Organization の Settings → Developer settings → GitHub Apps → New GitHub App | [Registering a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) | 記録なし |
| App 名 | GitHub 全体で一意、34 文字以内 | 同上 | 記録なし |
| `Only on this account` | 所有アカウントにしかインストールできない | [Making a GitHub App public or private](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private) | 記録なし |
| `Any account` | 所有者と別のアカウントへインストールするために必要。公開 App になる。Marketplace への掲載は要らない | 同上 | 記録なし |
| 登録権限 | 登録した権限は App 全体の上限であり、発行ごとに渡す権限ではない。Metadata の読み取りは GitHub が必須とする | [Choosing permissions for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app)、[Permissions required for GitHub Apps](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps) | 記録なし |
| `metadata` の付加 | GitHub は App の権限に `metadata: read` を補う場合がある | 出典の記載なし | 記録なし |
| 権限とイベントの変更 | App が要求する権限・イベントの変更と、導入先による追加権限の承認には、公式の書き込み API がない | 出典の記載なし | 記録なし |
| インストール | 自分の App は App 設定の Install App から対象と `Only select repositories` を選んで導入する | [Installing your own GitHub App](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app) | 記録なし |

manifest による登録で GitHub が受理する入力と応答は、実環境で確かめていない。未確認の項目は[開発ツールの未確認事項](../verification/github/index.html#app-tool-unverified)に列挙する。

<a id="user-access-token"></a>

## User Access Token

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 利用範囲 | 本人と App の両方が持つ権限・対象の共通部分に限られる | [Generating a user access token for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app) | 記録なし |
| 期限 | `Expire user authorization tokens` が有効なとき、通常の User Access Token は既定 8 時間、refresh token は 6 か月 | 同上 | 記録なし |
| Device Flow | 親となる User Access Token の取得だけなら Callback URL と Client secret を要しない | 同上 | 記録なし |
| `repository_id` | 通常の発行では、本人または App がアクセスできない対象を指定すると無視される | 同上 | 記録なし |

<a id="scoped-user-access-token"></a>

## Scoped User Access Token

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 発行 | 通常の User Access Token とは別の API で発行する。非 scoped の親 User Access Token に加え、Client ID と Client secret による Basic 認証を要する | [Create a scoped access token](https://docs.github.com/en/rest/apps/apps#create-a-scoped-access-token) | 記録なし |
| 期限・更新・個別失効 | 通常の User Access Token と同じとは確認していない | 出典の記載なし | 未確認 |

実測コマンドが参照する公式文書と確認日（2026-12-19、REST API の版 `2022-11-28`）は、[実測コマンドの手引き](../../scripts/github-scoped-live.md#official-references)が記録する。実測の条件は [Scoped User Access Token の実測](../verification/github/scoped-user-token.html)が定める。

<a id="webhook"></a>

## Webhook

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 再送 | GitHub は失敗した Webhook を自動では再送しない | 出典の記載なし | 記録なし |
| 署名 | 配信には本文の HMAC-SHA256 が付く。GitHub の文書が検証用のベクターを示す | 出典の記載なし | 記録なし |

<a id="audit-log"></a>

## Enterprise Cloud の監査ログ

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| トークンの特定 | 対象のイベントにトークンのハッシュが含まれる場合がある。照合できる範囲は、利用するプラン、イベント、発行側で保持する情報によって変わる | [Identifying audit log events performed by an access token](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/identifying-audit-log-events-performed-by-an-access-token) | 記録なし |

<a id="github-cli"></a>

## GitHub CLI

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 認証 | 環境変数で渡したトークンを認証に使う | [gh help environment](https://cli.github.com/manual/gh_help_environment) | 記録なし |
| 必要な権限 | 各操作が内部で要求する権限は操作ごとに異なる | 出典の記載なし | 記録なし |
