# 主体と権限委譲

[全体設計](../README.md) · [詳細設計](README.md) · [Credential の管理](credentials.md)

権限委譲では、申請する主体、承認の根拠、権限を使う主体を区別します。この区別があると、申請を受け付けた理由と、最終的に権限を渡した理由を後からたどれます。

## 主体と役割

認証・認可の対象となる主体を Principal と呼びます。Human と Workload はそれぞれ独立した Principal です。AI エージェント、CI ジョブ、自動化されたプロセスはいずれも Workload に含まれます。

[1 インスタンスにつき 1 人の Human](../README.md#コア仕様1-インスタンスにつき-1-人の-human) が、MVP では Delegator と Approver を兼ねます。将来の [DA 経路](delegation-authority.md)では親 Workload も Delegator になりますが、権限の起点と本人の意思決定は変わりません。役割は別の利用者を表しません。

| 役割 | 責任または関係 | MVP で担う主体 |
| --- | --- | --- |
| Requester | 権限を申請する | Workload |
| Delegator | 自身に認められた範囲で権限を委譲する | CLI にログインしてセッションを開始した Human |
| Approver | 個々の申請または委譲条件を審査し、承認または拒否する | 事前承認も個別承認も Delegator 本人 |
| Delegatee | 権限の委譲を受ける | 申請元の Workload |
| Credential Recipient | 外部サービスの Credential を受け取る | 申請元の Workload |

MVP では、Broker が [Workload Session](workload.md) ごとに一時的な Workload Principal を作成します。同じ Human が複数のセッションを開始しても、それぞれの申請者と Grant は独立しています。

[Proxy 連携](../extensions/proxy.md)では Delegatee と Credential Recipient が別の主体になり得ます。

## 身元の保証と委譲権限

申請者の身元を保証する主体は、どの Workload が申請したかを判断する根拠を提供します。Delegator は、どの権限をその Workload に渡すかを決める主体です。両者の関係は Mitomein の認可規則で定めます。

MVP では、CLI でログインした人が開始したセッションから Delegator を特定できます。将来、[実行基盤の証明](../extensions/workload-identity.md)から Workload を識別する場合は、その Workload からの申請を本人が認めているかを別途判定します。実行基盤を信頼しただけで、その配下の全 Workload に委譲を認めることはありません。

## 操作する権限と委譲する権限

**本人が現に持つすべての権限の和集合が、委譲可能な権限の上限です。** Mitomein が本人に権限を付与し直すことはありません。本人の権限を超える操作を、ポリシーや個別承認で許可することもできません。

本人が持つ権限を H、Workload が申請した権限を R、本人が承認した権限を A、実際に委譲する権限を D とすると、**D ⊆ H ∩ R ∩ A** を満たす必要があります。各権限には対象と操作に加え、利用できるアカウントや条件も含みます。

Broker は発行・再発行時に、申請対象について本人が現在持つ権限を確認します。すべてのサービスの権限を事前に列挙する必要はありません。本人の権限を確認できない場合や、発行する認証情報の実効権限を上限内に制限できない場合は発行を拒否します。

## 承認の対象と Grant の成立

承認（Approval）は、承認権限を持つ主体が、特定の対象について委譲を認めた記録です。Broker は、承認者がその判断を行う権限と、Delegator が対象の権限を委譲できる根拠を確認します。

- **Policy の確定**は、不変の [Delegation Policy](delegation-policy.md) を Console で本人が作成する操作です。作成を最終承認とし、独立した Policy Approval オブジェクトや版は持ちません。同じ Policy を複数の申請に適用できますが、作成だけで個々の Grant は成立しません。CLI からは提案だけを作れます。
- **個別承認（Request Approval）** の対象は、一件の権限申請（Permission Request）です。MVP では、Broker が個別承認を求めたときに Delegator 本人が申請全体を審査します。

Broker は条件に一致する Policy の Permission を具体的な対象と操作ごとに合算し、同じ権限では Permit を ApprovalRequest より優先します。未一致は未委譲です。GitHub アダプターによる申請全体の評価結果を Decision と呼びます。Permit なら確定済み Policy と評価結果が委譲の根拠となり、RequireApproval ならその申請に対する個別承認も必要です。Provider 必須承認は省略できません。委譲が成立したときに、その内容を Grant として記録します。

```mermaid
flowchart TB
    H["本人が Console で作成・確定"] --> P["有効な Delegation Policy の集合"]
    P --> E["申請全体の評価（Policy Evaluation）"]
    R["署名を検証した申請"] --> E
    E -->|"Permit"| G["申請ごとに Grant を作成"]
    E -->|"Require Approval"| A["本人が Console で審査"]
    E -->|"Deny"| X["発行せずに終了"]
    A -->|"Request Approval"| G
    A -->|"拒否・期限切れ"| X
    G --> C["Credential 発行時の再確認"]
```

同じ Workload でも申請ごとに独立した Grant を使います。追加の権限を申請したときも同じ規則で評価します。委譲の根拠を確認できない場合は発行を止めます。

## 意思決定の責任と追跡の範囲

委譲を認めた Human は、自分の判断について説明責任（Accountability）を負います。本人が Policy を事前承認し、個別承認が必要な申請も自分で審査します。

Grant から、依存した Policy と Permission Set、各 Policy が支えた具体的な権限、必要な個別承認をたどり、それぞれについて次の二点を確認できれば、追跡は完了します。

- どの Human が、いつ、どの対象に何を認めたか。
- その Human が当時、その判断を行う権限を持っていた根拠は何か。

導入時にそのインスタンスを利用する本人を登録します。導入を代行した人には、本人に代わって承認する権限はありません。[Policy の見直しや取り消し](delegation-policy.md#変更と失効)も本人が行います。

## 権限昇格の防止

Broker は対象リソースと操作の組ごとに、次の上限を確認します。あるリソースに対して許可された操作を、別のリソースにも適用するには、その組に対する委譲の根拠が必要です。

| 判断する時点 | 超えてはならない範囲 |
| --- | --- |
| 承認 | 本人が委譲できる範囲と本人が承認した範囲の両方 |
| Grant の作成 | 申請の実効権限と Policy が認める範囲の両方。個別承認が必要な場合は、その承認範囲にも限る |
| Credential の発行・再発行 | 現在も有効な委譲の根拠と Grant が認める範囲。Provider 側の権限が増えても既存の Grant は広がらない |
| [再委譲（DA 経路、製品未導入）](delegation-authority.md) | 親 Delegation が明示的に再委譲を認めた範囲と期限。自身と全祖先の採用根拠も確認し、Workload に発行・署名権限は渡さない |

権限を行使できることと、その権限を他の主体に委譲できることは別々に確認します。既存の Grant を超える権限が必要になった場合は、新しい申請について改めて委譲の根拠を確認します。

## 侵害時の影響範囲の限定

すべての申請に有効な根拠があり、権限昇格が起きなくても、委譲した範囲で機微情報の流出や成果物の改変は起こり得ます。そこで、委譲を認める範囲を次の単位で確認します。

| 単位 | 確認する範囲 |
| --- | --- |
| Credential | 利用先で操作できる対象と操作の種類、有効期間 |
| Grant | 同じ申請に基づいて Credential を発行できる回数、期間、受領者 |
| Workload Session | 別々に申請すれば個別承認なしで取得できる権限の全体と、既に取得した権限 |
| 実行環境と利用先 | 別のセッションや認証経路、共有データ、後続の自動処理、[利用先で新たに付与できるアクセス権](../threat-model/scenarios.md#t14-privilege-persistence)を通じて影響が及ぶ範囲 |

Broker は申請ごとに Grant の上限を確かめます。本人は [Policy の承認](delegation-policy.md)時に複数の申請を通じた影響を確認します。実行環境と外部サービスの管理者は、[Mitomein を経由しない経路](../threat-model/evaluation.md)も含めて分離や保護の範囲を決めます。

## 申請で確定するもの

Permission Request は、特定の Workload があるセッションから提出した、ひとまとまりの権限申請です。Broker は次の情報を関連付けます。

- 申請元のセッション、申請者、委譲先、受領者、および委譲の根拠となる Delegator
- 作業の目的（Intent）、対象サービス、対象リソース、求める操作の集合（Permission Set）
- 希望する制約、外部サービスが実際に付与できる範囲、申請日時、個別に承認を求める場合の承認期限

申請の判断に使う情報は、その出所とともに扱います。

| 情報 | 用途 | 判断上の限界 |
| --- | --- | --- |
| Identity | 申請者を特定し、履歴を関連付ける | 主体を識別できても、委譲できる権限は決まらない |
| 属性（Attribute） | 所属や実行環境を申請資格の判定に使う | 信頼する発行者が保証した意味と範囲に限る。異なる発行者の同名の属性は別々に評価する |
| 目的（Intent） | 要求した権限が今回の作業に必要かを人が判断する | 申請者の自己申告であり、実際の操作を拘束しない |

表示名は承認者が対象を見分ける補助に使います。本人の識別と認可の根拠には使いません。承認画面では、申請の目的に加え、外部サービスが実際に許可する操作の範囲を伝えます。

## 個別承認を求めた申請の状態

評価結果が Require Approval の場合、Broker は対象と権限を外部サービスの単位で解釈し、承認者が判断する内容を固定します。人はその内容全体を承認するか拒否します。対象、権限、制約、受領者が変わる場合は新たな申請を求めます。

MVP の個別承認時に Broker は、申請が有効であること、[Console で認証した本人](human.md)が申請元の Delegator と一致すること、本人に対象範囲の委譲権限があることを確認します。[GitHub App](../mvp/github.md) に付与された権限は、トークンに含められる権限の上限です。Human の上限は本人の現在の GitHub 権限で別途確認し、Workload への委譲には有効な Policy の根拠を必要とします。

```mermaid
stateDiagram-v2
    state "審査待ち" as Pending
    state "承認済み" as Approved
    state "本人が拒否" as Rejected
    state "期限切れ" as Expired
    state "取消済み" as Cancelled
    [*] --> Pending
    Pending --> Approved : 承認
    Pending --> Rejected : 拒否
    Pending --> Expired : 承認期限を経過
    Pending --> Cancelled : 申請を取り消し
```

本人が拒否した場合は、その判断を Broker の評価結果である Require Approval とともに記録します。承認、拒否、期限切れ、取り消しが競合しても、確定する結果は一つです。同じ承認が再送されても Grant を重複して作りません。承認済みの申請と Grant の対応は、後続の発行処理が失敗しても追跡できるようにします。

## Grant の効力

Grant には、誰の権限で、誰に、どの対象と操作を、どの条件で許可したかを記録します。判断時の委譲権限と承認権限の根拠も、後から確認できるようにします。すべての Grant を申請、適用した Policy と Permission Set、各 Policy が支えた具体的な権限、Decision に紐付けます。Require Approval の場合は、その申請への Request Approval も紐付けます。

Broker は Credential を発行するたびに、Grant の有効性、受領者、実効権限を確認します。申請者が後から指定した情報で承認範囲を広げることはできません。

有効期限の経過または明示的な取り消しによって、新しい発行はできなくなります。発行回数の上限に達した Grant からも追加発行はできません。発行済みの認証情報に対する効力は [Credential の管理](credentials.md) に従います。
