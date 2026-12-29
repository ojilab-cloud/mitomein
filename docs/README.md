# Mitomein の全体設計

[プロジェクト概要](../README.md)

## コア仕様：1 インスタンスにつき 1 人の Human

**Human が Workload に権限（Permissions）を委譲します。** 各インスタンスを利用できる Human は、あらかじめそのインスタンスに登録した本人 1 人だけです。これは MVP に限らず、すべての利用形態に適用します。

- 委譲する権限の起点は常にその本人です。MVP の委譲元は本人であり、将来の [DA 経路](design/delegation-authority.md)では親 Workload から子への再委譲も認めます。別の Human の権限は加えません。
- 別の人が利用するには、その人専用のインスタンスを別途デプロイします。デプロイを代行しても、代行者はそのインスタンスの利用者にも承認者にもなりません。
- 本人が委譲ポリシーを定め、個々の申請を承認または拒否します。本人に委譲権限を付与する別の Mitomein 管理者は設けません。
- **Mitomein を通じて委譲できる権限の上限は、その Human が現に持つすべての権限の総和です。** 総和とは、サービス・アカウント・対象・操作・適用条件の対応を保った和集合です。異なる対象で持つ権限を組み合わせて、本人が持たない権限を作ることはできません。
- 本人確認や端末のペアリングだけでは、Workload に権限を付与しません。個々の委譲は、本人が持つ権限のうち、申請された範囲と本人が認めた範囲の両方に限ります。外部サービスの制約によって、この範囲がさらに狭まることはあります。

Console と CLI は、登録済みの Human が 1 人に定まらない場合に利用を拒否します。本人のポリシーが未設定でも CLI をペアリングできます。外部サービスの権限は申請時と発行時に確認します。GitHub で現在対応するのは、[連携した Organization の owner](mvp/github.md#誰の権限で操作するか) です。

> すべての権限行使には、有効な権限委譲の根拠が存在し、その根拠を権限を有する主体の意思決定まで遡ることができる。
>
> 委譲を通じた権限昇格（Privilege Escalation）を許さない。委譲先が得る権限は、委譲元が委譲できる範囲と、今回の承認範囲の両方に収まる。
>
> 侵害時の影響範囲を限定する（Blast Radius Reduction）。一つのワークロードが侵害されても、行使できる権限を作業に必要な対象・操作・期間に絞り、他の業務や利用者への波及を抑える。

この三つの原則に沿って、個々の申請と、同じ環境で複数の申請を続けたときの影響を確認します。

## 目次

| 文書 | 確認できること |
| --- | --- |
| [導入背景と脅威モデル](threat-model/README.md) | 開発組織が守る資産、侵害が広がる経路、導入前後で影響範囲を比べる方法 |
| [詳細設計](design/README.md) | 委譲の根拠と Delegation Policy、権限の上限と影響範囲、認証、Credential、技術選定 |
| [MVP](mvp/README.md) | 初期リリースの範囲、GitHub で保証できること、未決定事項と完了条件 |
| [今後の拡張](extensions/README.md) | GitHub Actions のジョブからの申請、実行基盤の属性に基づく Policy、再委譲、利用回数の制限、Proxy 連携 |
| [Miniflare の接続元情報の自動取得](research/miniflare.md) | ローカルの検査と開発サーバーで取得を止める方法、確認結果と制限 |
| [調査メモ：Windows ホストと Linux ゲストの認証](research/hyper-v.md) | Hyper-V、TPM、Windows Hello の実測、失敗した方法、未確認の保証 |
| [Windows サービスは本人確認の何を検証できるか](research/windows-hello.md) | Windows Hello の結果と署名の違い、WebAuthn の検証案、登録と本人操作の未確認事項 |

## 権限行使の根拠をどうたどるか

人（Human）がワークロード（Workload）に権限を委譲します。Workload は独立した主体であり、起動した人の権限を自動的には引き継ぎません。

| たどる対象 | 確かめること |
| --- | --- |
| 外部サービスでの権限行使 | いつ、どのリソースに、どの操作が行われたか。その操作に使われた認証情報を特定できるか |
| 認証情報（Credential） | どの委譲に基づき、誰に、どの実効権限と有効期間で認証情報を渡したか |
| 個々の権限委譲（Grant） | どの Workload のどの申請に対して、誰の権限を、どの範囲と条件で委譲したか |
| 委譲の根拠 | 誰が何をいつ承認したか。委譲と承認に必要な権限は当時有効だったか。申請は承認範囲に収まっていたか |

[意思決定の責任を負う Human](design/delegation.md#意思決定の責任と追跡の範囲) が、委譲の妥当性と見直しの要否を判断します。Broker は現在有効な決定に従います。[監査記録](design/delegation-policy.md#認可判断と監査記録)から当時の判断をたどれます。過去の判断との違いだけで今回の認可結果が変わることはありません。

**行使時に確認できる範囲** は接続先によって変わります。Workload が Credential を直接使う場合、操作と発行記録の対応を確かめるには、利用先で両者を結び付けられる監査情報が必要です。Grant を取り消しても、発行済みの Credential が有効な間は利用が続く可能性があります。[Credential の管理](design/credentials.md)では、発行を止められる時点と、実際に操作できなくなる時点を区別します。

## 権限昇格をどう防ぐか

委譲を受けた Workload は、それまで持っていなかった権限を行使できるようになります。その上限は、委譲元に認められた委譲範囲と、今回の申請に対して有効な承認の両方で決まります。Broker や GitHub App がより広い権限を持っていても、Workload に渡せる範囲は広がりません。

Broker は [Grant の作成時](design/delegation.md) に委譲の上限を確認します。[Credential の発行時](design/credentials.md) には、Grant とその根拠が有効であることを再確認し、外部サービスが暗黙に付与する権限まで含めて照合します。実効権限が Grant を超える場合や、範囲を確定できない場合は Credential を引き渡しません。

## 侵害時の影響範囲をどう限定するか

一件の申請が正当でも、同じ環境で複数の申請を行えると被害が広がることがあります。非公開の情報を読む権限と、外部に公開する権限を別々に取得できれば、両方を同時に持たなくても情報は流出し得ます。

本人は [Delegation Policy の事前承認](design/delegation-policy.md)にあたり、同じセッションから個別承認なしで取得できる権限の全体を確認します。Broker は申請ごとに対象と権限を絞ります。開発組織は、[同じ端末から使える別の認証経路や、変更が及ぶ配布先](threat-model/evaluation.md)も含めて影響を評価します。

短命な認証情報でも、利用先で別のアクセス手段を作れる場合があります。[元の認証情報が失効した後もアクセスが続くリスク（T14）](threat-model/scenarios.md#t14-privilege-persistence)を踏まえ、Human がその操作を Workload に委譲してよいか判断します。

## 委譲を認める意思決定

MVP の委譲者（Delegator）は、インスタンスに登録した本人です。本人がどの GitHub Organization やリポジトリのどの操作を Workload に認めるかを決めます。Google Workspace による本人確認は、GitHub 上の権限の根拠にはなりません。

本人が Policy を確定する操作と、具体的な申請への個別承認は区別します。Policy に版、置き換え関係、独立した Policy Approval オブジェクトはありません。CLI の変更要求は 15 分間の提案として保存し、Console で本人が受理するまで有効になりません。

| 承認 | 対象 | MVP での承認者 |
| --- | --- | --- |
| Policy の作成・確定 | 一つの Condition × 一つの Permission Set × 一つの Rule からなる不変の [Delegation Policy](design/delegation-policy.md)。Console の作成を最終承認とする | Delegator 本人 |
| 個別承認（Request Approval） | 対象と実効権限を確定した一件の権限申請（Permission Request） | CLI にログインした Delegator 本人 |

Broker は、条件に一致する複数の Policy を具体的な権限ごとに合算します（Policy Evaluation）。Rule は Permit と ApprovalRequest で、同じ権限には Permit が優先し、一致なしは未委譲です。明示的な Deny Rule はありません。GitHub アダプターは Provider 必須承認と本人・Installation・セッションの上限を保ち、申請全体の Decision を決めます。

- **Permit（許可）** なら、確定済み Policy と評価結果を根拠に Grant を作成します。
- **RequireApproval（承認要求）** なら、さらに本人が Console でその申請を個別承認したときに Grant を作成します。
- **Deny（拒否）** なら、申請を拒否します。本人に承認を求めることも、Grant を作成することもありません。

[GitHub 向けの初期方針](mvp/permissions.md)では、通常の開発や既存の Workflow の実行に事前承認を適用できます。Workflow ファイルの変更とリポジトリや組織の管理には個別承認が必要です。同じ Workload Session でも、ある申請への個別承認が他の Grant の範囲を広げることはありません。

CLI のログインセッションが終了すると、Broker はそのセッションに基づく新たな発行を止めます。[発行済みの GitHub トークン](mvp/github.md)は失効が成功するか、GitHub が定めた期限に達するまで利用できる可能性があります。

## 四つのコンポーネント

CLI が申請を送り、Broker が Policy を評価します。個別承認が必要なときは Console を使います。破線は将来 Proxy を導入した場合の経路です。

```mermaid
flowchart TB
    H["Human"] -->|"ログイン"| C["CLI"]
    H -->|"申請の確認"| U["Console"]
    W["Workload"] --> C
    U -->|"承認・拒否"| B["Broker"]
    C -->|"申請・取得"| B
    B <-->|"本人確認"| O["Identity Provider"]
    B -->|"発行・失効の要求"| S["Credential Provider"]
    W -->|"直接利用"| A["外部サービス"]
    W -.->|"隔離環境からの利用"| P["Proxy（任意）"]
    P -.->|"取得"| B
    P -.->|"認証情報を提示"| A
```

| コンポーネント | 誰のために何をするか |
| --- | --- |
| Broker | 申請者と承認者を認証し、Policy を評価する。Grant とその根拠を記録し、Credential の発行・失効を管理する |
| CLI | Workload のセッションを確立し、申請、結果の取得、対象プロセスへの Credential の引き渡しを担う |
| Console | 個別承認が必要な申請を本人に提示し、承認・拒否を受け付ける。判断の履歴を表示する |
| Proxy | 隔離環境からの外向き通信を仲介し、外部サービスに Credential を提示する。導入は任意 |

CLI と Console は Broker のクライアントです。MVP では Workload が外部サービスを直接利用します。Broker は Proxy がない環境でも申請から発行までを完結できます。

## 誰が何を保証するか

Workload の身元を保証する主体と、権限を委譲する主体は独立しています。信頼する実行基盤から届いた申請でも、誰の権限をどの範囲で渡せるかは Broker が別に判定します。

| 問い | 判断の根拠 | MVP での扱い |
| --- | --- | --- |
| ログインした人は誰か | Human の Identity Provider による本人確認 | Google Workspace の認証結果を Broker が OIDC で検証する |
| どの Workload が申請したか | [Workload の識別と鍵の所持証明](design/workload.md) | Broker が Delegator のログインを起点に一時的な主体を作り、セッション鍵による署名を検証する |
| 誰が何を委譲できるか | [Mitomein の認可判断](design/delegation.md) | Delegator の委譲可能範囲と Policy を照合し、必要な場合は本人の個別承認も確認する |
| 外部サービスが実際に許可する操作は何か | [Credential Provider が保証できる範囲](design/credentials.md) | GitHub App を通じて対象と権限を限定したトークンを発行する |

Human の Identity Provider と Credential Provider は独立して選べます。GitHub のように、Credential の発行元と利用先が同じ場合もあります。

将来は、実行基盤で Workload の身元を証明する **Workload Identity Provider** を信頼する構成も検討します。発行者が安定した識別子を提供すれば、個々の Workload をあらかじめ Broker に登録せずに、同じ主体の複数のセッションを追跡できます。

[実行基盤との連携と鍵の所持証明](extensions/workload-identity.md)では WIF と WIMSE を、[外部の OAuth 認可サーバーとの連携](extensions/wag.md)では WAG を扱います。#60 の [DA と Delegation Assertion](design/delegation-authority.md)も製品未導入です。確定済みの契約と内部実証はありますが、いずれも MVP の経路には導入しません。現在の GitHub トークンは Provider 固有の資格情報であり、汎用の委譲証明ではありません。

[GitHub Actions との連携](extensions/github-actions.md)では、実行中のジョブを独立した申請者として扱う予定です。Workflow を編集するための承認と、ジョブが実行時に外部サービスを利用するための承認は別々に判断します。

## MVP で権限が渡るまで

[GitHub での委譲](mvp/README.md)では、事前承認済みの操作にも署名付きの申請が必要です。Broker は申請のたびに、対象と実効権限を確かめます。

```mermaid
sequenceDiagram
    participant H as 開発者
    participant W as Workload と CLI
    participant B as Broker
    participant G as GitHub
    H->>B: CLI からログイン
    B->>B: 本人に紐付く Workload Session を確立
    W->>B: 署名付きの権限申請
    B->>B: セッションと委譲権限を確認し、Policy を評価して Decision を記録
    alt Permit
        B->>B: 事前承認を適用
    else Require Approval
        B->>H: Console に申請と実効権限を提示
        H->>B: 承認または拒否
        B->>B: 本人と判断内容を確認し、結果を記録
    else Deny
        B->>B: 拒否理由を記録
    end
    alt 委譲の根拠が有効で許可が成立
        B->>B: 申請に対する Grant を作成
        B->>G: 対象と権限を絞って発行を依頼
        G-->>B: トークン
        B-->>W: 発行結果を確認して引き渡し
    else 拒否または確認に失敗
        B-->>W: 発行せずに結果を通知
    end
```
