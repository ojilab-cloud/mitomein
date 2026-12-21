# Workload Authorization Grant（WAG）

[今後の拡張](README.md) · [実行基盤と Workload Identity の連携](workload-identity.md) · [主体と権限委譲](../design/delegation.md)

実行基盤が多数の Workload を生成する環境では、外部サービスごとに各 Workload を登録する運用が難しくなります。共通の認証情報を配ると、今度はどの Workload がアクセスしたかを区別できません。

Workload Authorization Grant（WAG）は、認可サーバーが実行基盤の発行者をあらかじめ信頼し、初めて接続する Workload にも個別のアクセストークンを発行できるようにする提案です。Mitomein では、実行主体の識別とアクセスの判断を分ける考え方を取り入れます。ここでは[技術選定の方針](../design/platform.md)に沿って、草案と現行設計の違いを整理します。

## 二つの Grant の関係

| 観点 | WAG | Mitomein の Grant |
| --- | --- | --- |
| 表すもの | Workload が自らの権限でアクセストークンを求めるための署名付き JWT | 承認済みの Policy を評価し、必要な場合に個別承認を得て成立する権限委譲 |
| 作成する主体 | 実行基盤の Workload Identity Provider | 委譲の根拠を確認した Broker |
| 判断する主体 | 受け取った OAuth 認可サーバーが付与する権限を決める | Broker が委譲の条件を照合し、Credential の発行可否を決める |
| 期限の意味 | 認可サーバーに提示できる期間 | 委譲を根拠に新しい発行を受けられる期間 |

WAG 草案は、Workload が自身の名義でアクセスする場合を対象としています。人や他の主体を代理する権限の伝達は仕様の対象外です。WAG の検証に成功しても、誰が何を承認したかは分かりません。Mitomein では Permission Request、委譲の根拠、Grant の対応を保持します。

## 信頼を設定する単位

認可サーバーは、Workload Identity Provider の発行者識別子、信頼する公開鍵の取得元、必要なテナント条件を登録します。初めて見る Workload でも、その発行者の登録に基づいて審査できます。Workload ごとの OAuth クライアント登録は不要です。

```mermaid
sequenceDiagram
    participant I as Workload Identity Provider
    participant W as Workload
    participant A as OAuth 認可サーバー
    participant R as 利用先の API
    I->>W: 対象の認可サーバー向けに WAG を発行
    W->>A: WAG と利用したいリソースを提示
    A->>A: 発行者の登録、署名、主体、宛先を検証
    A->>A: 自身の規則で権限を決定
    A-->>W: 利用先を限定したアクセストークン
    W->>R: アクセストークンを提示
```

Workload の識別には、一意に照合できた発行者の登録と主体識別子（sub）の組を使います。発行者は同じ識別子を別の Workload に再割り当てしません。共有の発行者を使う場合、テナントを区別する条件も登録の一部です。表示名や属性の文字列が一致しても、それだけで同じ主体とは判断しません。

## 相互運用が必要になった場合の比較

以下は WAG への対応を仮定した比較です。いずれの役割も現行の Broker の要件には含めません。

### 外部の WAG を受け入れる（Consumer）

Broker が OAuth 認可サーバーの役割を担い、信頼する実行基盤の WAG を検証します。発行するアクセストークンの用途は、Mitomein への権限申請など、Broker が直接管理する操作に限定する構成が考えられます。

[WAG 草案第 6.2 節](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02#section-6.2) に従い、発行者の登録時に、どの属性を根拠にどの操作をアクセストークンに認めるかを定めます。表示名は判断から除きます。Mitomein は申請ごとに [Delegation Policy](../design/delegation-policy.md) を評価し、個別承認が必要な場合は承認者を特定します。外部サービスの Credential の取得には、別途有効な Mitomein の Grant が必要です。

### 外部向けに WAG を発行する（Issuer）

Mitomein が実行基盤と連携して Workload の身元と識別子のライフサイクルに責任を持てる場合に、Workload Identity Provider の役割を担う案です。接続先の認可サーバーが Mitomein を信頼する設定を必要とします。

利用先で最終的に許可される操作は、接続先の認可サーバーが決定します。Mitomein の承認を発行条件にする場合は、承認された範囲を接続先でどこまで強制できるかを確認します。人を代理する権限を接続先まで伝える用途には、別途委譲の関係を伝える仕組みが必要です。

受け入れと発行は独立して採否を判断します。どちらも MVP の GitHub App 連携には必要ありません。

## 受け入れ時に検討する制約

- **用途と宛先** — WAG の種類、発行者、署名、有効期間、宛先を検証し、他の JWT との取り違えを防ぎます。WAG の宛先は認可サーバー、取得したアクセストークンの利用先は対象の API です。
- **鍵の所持** — 草案第 02 版の WAG は Bearer 形式です。実行基盤による署名だけでは提示者の秘密鍵所持を証明できません。セッション鍵への紐付けを保証するには、[WIMSE の所持証明](workload-identity.md)などを使い、双方の主体と鍵の対応を検証する条件を別途定めます。
- **再利用の防止** — 同じ登録に属する同一の JWT 識別子（jti）を有効期間中に再受理しない方針を検討します。WAG の再提示、HTTP 要求の再送、取得後のアクセストークンの利用回数はそれぞれ別に判定します。
- **更新と失効** — WAG に対する応答で Refresh Token は発行しません。更新には新たな WAG を求め、その時点の認可規則で判断します。特定の Workload への発行を止めた後も、既存のアクセストークンは利用先が失効を確認するか期限に達するまで有効な場合があります。

## 参照仕様

[WAG 草案第 02 版](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02)は 2026 年 11 月 2 日公開の Internet-Draft です。第 9 節では所有者の扱い、鍵の所持証明、再提示の拒否が未解決の論点に挙がっています。採用時は草案の改訂と接続先が要求する条件を確認します。

IETF の草案で定める WAG の提示は [RFC 7523 第 2.1 節](https://www.rfc-editor.org/rfc/rfc7523.html#section-2.1) の JWT Authorization Grant に基づきます。宛先の扱いは [RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html) も参照します。[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) のトークン交換は Workload が WAG を取得する経路の候補です。

[Anthropic の発表](https://claude.com/ja/resources/articles/workload-authorization-grant)は導入の背景を、[Claude Managed Agents の受け入れ要件](https://platform.claude.com/docs/ja/managed-agents/accept-workload-authorization-grants)は製品固有の属性や再提示の扱いを説明しています。
