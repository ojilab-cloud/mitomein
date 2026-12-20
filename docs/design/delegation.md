# 主体と権限委譲

[全体設計](../README.md) · [詳細設計](README.md) · [Credential の管理](credentials.md)

権限委譲では、申請する主体、承認の根拠、権限を使う主体を区別します。この区別があると、申請を受け付けた理由と、最終的に権限を渡した理由を後からたどれます。

## 主体と役割

認証・認可の対象となる主体を Principal と呼びます。Human と Workload はそれぞれ独立した Principal です。AI エージェント、CI ジョブ、自動化されたプロセスはいずれも Workload に含まれます。

Principal が一つの委譲で担う役割は次のとおりです。

| 役割 | 責任または関係 | MVP で担う主体 |
| --- | --- | --- |
| Requester | 権限を申請する | Workload |
| Delegator | 自身に認められた範囲で権限を委譲する | CLI にログインしてセッションを開始した Human |
| Approver | 個々の申請または委譲条件を審査し、承認または拒否する | 事前承認は管理者の役割を担う Human、個別承認は Delegator 本人 |
| Delegatee | 権限の委譲を受ける | 申請元の Workload |
| Credential Recipient | 外部サービスの Credential を受け取る | 申請元の Workload |

MVP では、Broker が [Workload Session](workload.md) ごとに一時的な Workload Principal を作成します。同じ Human が複数のセッションを開始しても、それぞれの申請者と Grant は独立しています。

将来、個別申請の代理承認を認める場合は Delegator と Approver が、[Proxy 連携](../extensions/proxy.md)では Delegatee と Credential Recipient が別の主体になり得ます。

## 身元の保証と委譲権限

申請者の身元を保証する主体は、どの Workload が申請したかを判断する根拠を提供します。Delegator は、どの権限をその Workload に渡すかを決める主体です。両者の関係は Mitomein の認可規則で定めます。

MVP では、CLI でログインした人が開始したセッションから Delegator を特定できます。将来、[実行基盤の証明](../extensions/workload-identity.md)から Workload を識別する場合は、どの Delegator に申請できるかを別途判定します。実行基盤を信頼しただけで、その配下の全 Workload に委譲を認めることはありません。

Workload が別の Workload を起動しても、権限は引き継がれません。将来、[再委譲](../extensions/delegation-policy.md)を扱う場合も、Broker が申請元と委譲先を特定し、親 Grant が認める委譲範囲を確認します。親 Workload が子の身元を保証することは再委譲の要件に含めません。

## 操作する権限と委譲する権限

**Access Permission** は主体自身が対象を操作できる範囲です。**Delegation Permission** はその主体が別の主体にどの権限を渡せるかを定めます。片方からもう片方を自動的に導くことはできません。

MVP では、管理者が Mitomein 上で Human ごとの委譲可能範囲を明示します。誰のどの判断でその範囲が設定・変更・取り消しされたかを記録します。委譲者は自分で起動した Workload の申請を自分で承認できるため、管理者はその人自身が Workload を通じて行使できる権限として審査します。

## 承認の対象と Grant の成立

承認（Approval）は、承認権限を持つ主体が、特定の対象について委譲を認めた記録です。Broker は、承認者がその判断を行う権限と、Delegator が対象の権限を委譲できる根拠を確認します。

- **事前承認（Policy Approval）** の対象は、[Delegation Policy](delegation-policy.md) の特定の版です。同じ版を複数の申請の評価に使えます。承認した時点では、個々の Workload への委譲は成立しません。
- **個別承認（Request Approval）** の対象は、一件の権限申請（Permission Request）です。MVP では、Broker が個別承認を求めたときに Delegator 本人が申請全体を審査します。

Broker が申請を評価した結果を Decision と呼びます。Permit なら事前承認と評価結果が委譲の根拠になります。Require Approval なら、その申請に対する個別承認も必要です。委譲が成立したときに、その内容を Grant として記録します。

```mermaid
flowchart TB
    H["管理者の Policy Approval"] --> P["有効な Delegation Policy"]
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

委譲を認めた Human は、自分の判断について説明責任（Accountability）を負います。管理者は委譲権限の設定と Policy の事前承認を担い、MVP で個別承認が必要な場合は Delegator 本人がその申請を審査します。

Grant から委譲権限の設定と必要な承認をたどり、それぞれについて次の二点を確認できれば、追跡は完了します。

- どの Human が、いつ、どの対象に何を認めたか。
- その Human が当時、その判断を行う権限を持っていた根拠は何か。

Mitomein は、導入時に最初の管理者に与えられた決定権とその範囲を信頼の起点とします。最初の管理者の選任は導入者が担います。

管理者が交代しても、過去の承認記録には当時の承認者を残します。以後の見直しや取り消しは、現在その範囲の決定権を持つ Human が担います。[承認済みの版の効力](delegation-policy.md#変更と失効)と、承認者が今後行える判断の範囲を区別します。

## 権限昇格の防止

Broker は対象リソースと操作の組ごとに、次の上限を確認します。あるリソースに対して許可された操作を、別のリソースにも適用するには、その組に対する委譲の根拠が必要です。

| 判断する時点 | 超えてはならない範囲 |
| --- | --- |
| 承認 | Delegator が委譲できる範囲と Approver が承認できる範囲。代理承認でも Approver 自身の権限を上乗せできない |
| Grant の作成 | 申請の実効権限と Policy が認める範囲の両方。個別承認が必要な場合は、その承認範囲にも限る |
| Credential の発行・再発行 | 現在も有効な委譲の根拠と Grant が認める範囲。Provider 側の権限が増えても既存の Grant は広がらない |
| 再委譲（将来） | 親 Grant が明示的に再委譲を認めた範囲。親から引き継いだ制約を緩めることはできない |

権限を行使できることと、その権限を他の主体に委譲できることは別々に確認します。既存の Grant を超える権限が必要になった場合は、新しい申請について改めて委譲の根拠を確認します。

## 侵害時の影響範囲の限定

すべての申請に有効な根拠があり、権限昇格が起きなくても、委譲した範囲で機微情報の流出や成果物の改変は起こり得ます。そこで、委譲を認める範囲を次の単位で確認します。

| 単位 | 確認する範囲 |
| --- | --- |
| Credential | 利用先で操作できる対象と操作の種類、有効期間 |
| Grant | 同じ申請に基づいて Credential を発行できる回数、期間、受領者 |
| Workload Session | 別々に申請すれば個別承認なしで取得できる権限の全体と、既に取得した権限 |
| 実行環境と利用先 | 別のセッションや認証経路、共有データ、後続の自動処理、[利用先で新たに付与できるアクセス権](../threat-model/scenarios.md#t14-privilege-persistence)を通じて影響が及ぶ範囲 |

Broker は申請ごとに Grant の上限を確かめます。管理者は [Policy の承認](delegation-policy.md)時に複数の申請を通じた影響を確認します。実行環境と外部サービスの管理者は、[Mitomein を経由しない経路](../threat-model/evaluation.md)も含めて分離や保護の範囲を決めます。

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

MVP の個別承認時に Broker は、申請が有効であること、[Console で認証した本人](human.md)が申請元の Delegator と一致すること、本人に対象範囲の委譲権限があることを確認します。[GitHub App](../mvp/github.md) に付与された権限は、トークンに含められる権限の上限です。Human の委譲権限には別途、Mitomein 上の根拠が必要です。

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

Grant には、誰の権限で、誰に、どの対象と操作を、どの条件で許可したかを記録します。判断時の委譲権限と承認権限の根拠も、後から確認できるようにします。すべての Grant を申請、適用した Policy の版、Policy Approval、Decision に紐付けます。Require Approval の場合は、その申請への Request Approval も紐付けます。

Broker は Credential を発行するたびに、Grant の有効性、受領者、実効権限を確認します。申請者が後から指定した情報で承認範囲を広げることはできません。

有効期限の経過または明示的な取り消しによって、新しい発行はできなくなります。発行回数の上限に達した Grant からも追加発行はできません。発行済みの認証情報に対する効力は [Credential の管理](credentials.md) に従います。
