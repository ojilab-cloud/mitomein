# Human の認証と承認

[全体設計](../README.md) · [詳細設計](README.md) · [主体と権限委譲](delegation.md)

Broker は人の本人確認を OpenID Provider（OP）に委ねます。ログインした人と Mitomein の Human Principal を結び付け、申請ごとに委譲できる範囲を判定します。Console はその人が内容を確認し、意思を伝えるための画面です。

## CLI と Console での本人確認

MVP の Human 認証には Google Workspace だけを使います。GitHub の個人アカウントとの紐付けは求めません。組織の管理者が定めた [委譲可能範囲と事前承認の条件](delegation-policy.md) は、本人確認とは別に照合します。

CLI と Console は独立したセッションを使います。事前承認の範囲内で作業する限り、Console のログインも承認操作も必要ありません。個別承認が必要なときは、開発端末とは別の端末からも本人が判断できます。

| 場面 | 役割 | Broker が確認すること |
| --- | --- | --- |
| CLI でログインするとき | Delegator | 誰が [Workload Session](workload.md) を開始するか、その人に開始を許可できるか |
| Console で申請を判断するとき | Approver | 申請元の Delegator 本人か、対象の権限を委譲できるか |

Broker は、申請元のセッションに記録した Delegator と、Console で認証した人の **Human Principal** を照合します。同じ組織で同等の委譲権限を持つ別人でも、その申請を承認・拒否することはできません。本人が一致しても、対象の委譲権限がなければ承認は成立しません。

## セッションの有効範囲

CLI の Human Session は、そこから開始した Workload Session と Grant の有効期間の上限です。Console への再ログインでこの期限は延びません。CLI からログアウトすると、そのセッションを根拠にした新しい発行と再発行を止めます。

Google Workspace と Mitomein は[それぞれセッションを管理します](https://pages.nist.gov/800-63-4/sp800-63b.html)。Google Workspace 側のログアウトだけで Mitomein のセッションや GitHub トークンが直ちに失効するとは限りません。

## Console での個別承認（Request Approval）

```mermaid
sequenceDiagram
    participant H as Human
    participant U as Console
    participant B as Broker
    participant O as OpenID Provider
    H->>U: 申請を開く
    opt Console でのログインが必要
        U->>B: ログインを開始
        B-->>H: ブラウザを OP へ誘導
        H->>O: 本人確認
        O-->>B: ブラウザ経由で認可コードを返す
        B->>O: コードを交換
        O-->>B: ID トークン
        B->>B: 認証結果と本人の対応を検証
        B-->>U: セッションを確立
    end
    U->>B: 最新の申請を取得
    B-->>U: 承認対象を提示
    H->>U: 承認または拒否
    U->>B: 対象を指定して判断を送信
    B->>B: Delegator との一致、委譲権限、申請状態を再確認
```

Broker が Require Approval と判定した申請は、Console へのログインが完了しても審査待ちのままです。本人が申請内容を確認し、明示的に承認した場合に限り、Broker はその申請に対する個別承認を記録します。

## OIDC の共通要件

Broker を OpenID Connect の Relying Party（RP）とし、デプロイ時に信頼する発行者を選びます。接続先は次の条件を満たす OP です。

- Authorization Code Flow と PKCE の S256 を使い、認証要求と応答を同じブラウザのログイン処理に結び付けます。応答の取り違えと再利用を防ぎます。
- Discovery が返す発行者を設定済みの発行者と照合します。署名検証に使う鍵はその発行者の信頼済み鍵集合から選びます。
- ID トークンの署名、発行者、対象クライアント、有効期限、発行時刻、認証要求に結び付く nonce を検証します。許可する署名方式は接続先ごとに限定します。
- 必須スコープは openid のみです。表示名、メールアドレス、プロフィール画像を取得できない場合にも本人を識別できるようにします。

[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) に従い、外部 Identity の識別には発行者（iss）と主体識別子（sub）の組を使います。異なる OP のアカウントをメールアドレスの一致だけで同じ Human に紐付けると、承認権限が別人に移り得ます。OP の移行時には本人の対応を明示的に確認します。

## 接続先に依存する属性

| 接続先 | 考慮する差異 |
| --- | --- |
| [Google Workspace](https://developers.google.com/identity/openid-connect/openid-connect) | 初期接続先。組織を限定する場合は検証済み ID トークンの所属ドメイン（hd）を照合する。ログイン時のドメイン指定だけでは所属を保証できない |
| [Cloudflare Access for SaaS](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/saas-apps/generic-oidc-saas/) | OIDC の発行者として利用できる。グループ情報は上流 IdP と Access の設定に依存する |
| [OJILab IdP](https://github.com/ojilab-cloud/idp/blob/main/docs/design/standards-compliance.md) | メールアドレスやグループを要求せずに利用できること、許可する署名方式が一致することを確認する |

外部属性を内部の認可判断に使う場合は、その意味と信頼する発行者を設定します。所属確認に必要な属性が欠けているときは、所属を根拠にした承認を許可しません。MVP で検証する接続先は Google Workspace です。

## Console の個別承認画面

人が最初に確認するのは、誰にどの権限が渡り、いつまで使えるかです。

| 表示する情報 | 判断の根拠 |
| --- | --- |
| 申請者、委譲先、受領者 | Broker が確認した Workload Session と Delegator の対応 |
| 作業の目的、未検証の実行環境情報 | Workload の自己申告であることを明示 |
| 対象と権限、付随するアクセス | Provider が実際に付与する範囲 |
| Workflow 編集による影響 | [GitHub で許可する編集範囲](../mvp/permissions.md)、ジョブが利用し得る Secrets や外部権限、確認できていない影響 |
| [利用先で新しいアクセス手段を作れる操作](../threat-model/scenarios.md#t14-privilege-persistence) | 実効権限に含まれる鍵の登録やメンバーの追加と、その影響が元の認証情報の失効後も続き得ること |
| 申請期限、取得可能な期間、取得後の有効期限 | それぞれの期限と、早期失効を保証できるかどうか |

Console は Broker のセッションを Secure・HttpOnly 属性付き Cookie で利用します。Broker は状態を変える操作を CSRF から保護します。OP のトークンは Broker で処理します。MVP では認証のための Refresh Token を要求しません。

Console の静的アセットには CSP（同一オリジンのスクリプト・スタイル・画像・通信・マニフェストだけを許可し、埋め込み・フォーム送信・ベース URL の変更を禁止）、X-Frame-Options、nosniff、no-referrer を配信ヘッダーで設定します。

申請内容や承認結果はオフライン用にキャッシュしません。通知から開いた場合も対象を再取得し、接続できない間の承認や後からの自動送信を防ぎます。
