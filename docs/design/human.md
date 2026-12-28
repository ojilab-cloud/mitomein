# Human の認証と承認

[全体設計](../README.md) · [詳細設計](README.md) · [主体と権限委譲](delegation.md)

Broker は人の本人確認を OpenID Provider（OP）に委ねます。ログインした人と Mitomein の Human Principal を結び付け、申請ごとに委譲できる範囲を判定します。Console はその人が内容を確認し、意思を伝えるための画面です。

## CLI と Console での本人確認

MVP の Human 認証には Google Workspace だけを使います。ログインには GitHub 個人アカウントとの紐付けは不要ですが、GitHub の権限を委譲するには本人連携が必要です。[このインスタンスに登録した 1 人](../README.md#コア仕様1-インスタンスにつき-1-人の-human)だけを、検証済みの `iss` と `sub` の組で識別します。所属ドメインの一致だけではログインできません。[委譲可能範囲と事前承認の条件](delegation-policy.md)は本人確認とは別に、権限の申請時に照合します。

CLI と Console は独立したセッションを使います。CLI にログインするときは、別の端末のブラウザで Console を開き、CLI が開始した手続きを確認して承認します。CLI のセッションを確立した後は、事前承認の範囲内で作業する限り Console の操作は不要です。個別承認が必要なときも、開発端末とは別の端末から本人が判断できます。

| 場面 | 役割 | Broker が確認すること |
| --- | --- | --- |
| CLI でログインするとき | Delegator | Console の有効なセッションが登録した本人のものか、端末の確認コードが一致するか |
| Console で申請を判断するとき | Approver | 申請元の Delegator 本人か、対象の権限を委譲できるか |

Broker は、申請元のセッションに記録した Delegator と、Console で認証した人の **Human Principal** を照合します。同じ組織で同等の委譲権限を持つ別人でも、その申請を承認・拒否することはできません。本人が一致しても、対象の委譲権限がなければ承認は成立しません。

## セッションの有効範囲

CLI の Human Session は、そこから開始した Workload Session と Grant の有効期間の上限です。Console への再ログインでこの期限は延びません。CLI からログアウトすると、そのセッションを根拠にした新しい発行と再発行を止めます。

Google Workspace と Mitomein は[それぞれセッションを管理します](https://pages.nist.gov/800-63-4/sp800-63b.html)。Google Workspace 側のログアウトだけで Mitomein のセッションや GitHub トークンが直ちに失効するとは限りません。

CLI ログインを承認するときに有効な Console セッションが既にある場合は、そのセッションを再利用し、Google Workspace での再認証は求めません。未ログインまたはセッションが無効な場合だけ、既存の Console ログインを経て確認画面へ進みます。

本人は確認画面で 1〜24 の整数時間を選びます。初期値は毎回 6 時間です。Broker は運用上限を検証し、選択を承認に固定して、確立時から CLI Human Session と Workload Session の双方に適用します。既存セッションや通常の Console ログイン、Grant、トークンの期限は変更しません。[時間未指定の互換動作と移行](../mvp/cli-session.md#二つの期限とアクセス時の掃除)は別に定めます。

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
- 共通の必須スコープは openid のみです。Google の設定済み発行者（https://accounts.google.com）には openid email を要求しますが、メールアドレスの値は本人照合や認可に利用せず、保存もしません。表示名、メールアドレス、プロフィール画像を取得できない場合にも本人を識別できるようにします。

[OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) に従い、外部 Identity の識別には発行者（iss）と主体識別子（sub）の組を使います。異なる OP のアカウントをメールアドレスの一致だけで同じ Human に紐付けると、承認権限が別人に移り得ます。OP の移行時には本人の対応を明示的に確認します。

## 未登録の本人の確認

Console のコールバックで ID トークンの検証（所属ドメインの照合を含む）に成功し、対応する Human が未登録の場合は、Broker が 403 の HTML 画面に検証済みの iss と sub だけを表示します。表示は、そのブラウザに結び付いた有効なログイン手続きの本人に限ります。state は一度だけ消費し、自動登録、セッション作成、権限付与は行いません。管理者が本人の対応を確認し、明示的に登録するための情報です。

この応答はログイン用 Cookie だけを消去し、no-store、no-referrer、スクリプト・通信・フォーム送信・埋め込みを禁止する CSP を付けます。識別子は HTML として解釈されない形で表示し、ログには記録しません。認可コード、OP のトークン、クライアントシークレットは表示も記録もしません。その他の認証失敗は、理由を区別できない従来どおりの 401 の JSON 応答とし、iss と sub を返しません。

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

申請内容や承認結果はオフライン用に永続化しません。通知から開いた場合は Broker から対象を取得します。タブ切り替え、非表示、フォーカス喪失・復帰、戻る・進むキャッシュからの復元、通信接続状態の変化だけでは、表示中の内容と入力を破棄せず、再取得もしません。これらを理由とする手動再取得の操作や説明も表示しません。

判断は明示操作で Broker に送信し、その時点の認証・認可と対象の一致を Broker が検証します。通信失敗時に判断を保持して後から自動送信することはありません。明示ログアウトと Broker の 401 応答では表示中の内容を消し、未ログイン表示に切り替えます。

## CLI ログインの確認画面と残余リスク

Console は CLI ログインの確認 URL に含まれる fragment で手続きを特定し、任意の `session-ttl` をその画面の有効期間の初期選択だけに使います。未ログイン時は認証後に `sessionStorage` から一度だけ引き継ぎます。開始元と期限は Broker から再取得し、CLI の希望時間は初期選択にすぎないことを明示します。運用上限外の希望は選択可能な上限までに制限し、本人が実際に承認する時間を表示します。fragment 自体に承認の効力はありません。

2026-12-19 の本人の判断により、本人専用の Console は説明文を表示しません。CLI ログインの確認画面には、未検証の自己申告端末名、エッジが付与した開始元 IP と国、開始時刻と 10 分後の期限、CLI のログイン有効期間の選択（CLI 指定時は希望・上限制限・承認する時間）、確認コード入力、承認・拒否の操作、短い状態・エラーだけを表示します。承認の効果や注意書きは表示しません。

本人の意思を確認するため、Console へのログイン、推測できない手続き固有の URL、端末に表示された 8 文字の確認コードの入力、承認操作の四つを要求します。誤った確認コードを 5 回入力すると手続きはロックされ、以後は正しいコードでも承認できません。ペアリングの承認に委譲権限や Policy は不要です。

ただし、SSH 先の CLI と別端末のブラウザが物理的に近くにあることを確かめる手段はないため、攻撃者が自分の端末で開始した手続きの URL と確認コードを本人に送り、誤って入力・承認させるフィッシング（[承認誘導](../threat-model/scenarios.md#t17-承認誘導による-cli-ログイン)）は構造的に防げません。開始元情報の表示、確認コード入力と 5 回の誤入力でのロック、10 分の期限を対策とし、警告文には依存しません。これらをすべて満たしても承認誘導は防げず、残る危険は本人が受け入れる残余リスクとして扱います。

現在、Console の画面と Broker の [CLI ペアリング 4 経路](../mvp/deploy.md#3-vars-と-secrets-の準備)は本番入口に登録済みであり、`DB`、署名、Console ログイン、CLI 有効期間の設定がすべて有効になるまで 4 経路とも 503 を返します。手続きの期限は設計判断により 10 分（`CLI_LOGIN_LIFETIME_SECONDS` に `600` を指定）と決まっており、CLI Human Session と Workload Session の本番有効期間や本番公開経路の配備は未決です。
