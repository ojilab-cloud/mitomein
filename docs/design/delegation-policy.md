# Delegation Policy

[詳細設計](README.md) · [主体と権限委譲](delegation.md) · [Permission Set](../mvp/permission-sets.md) · [将来の委譲証明](../extensions/delegation-policy.md)

Delegation Policy は、Human が Workload に委譲する権限と条件を定めた、不変の独立した決定です。1 人の Human が複数の Policy を持てます。Policy に版、置き換え関係、独立した Policy Approval オブジェクトはありません。

## 本人による作成と確定

Console で本人が内容を確認して作成すると、その操作を最終承認として Policy が有効になります。保存後に別の承認を行う段階はありません。CLI からの作成要求は提案にとどまり、Console で本人が明示的に受理するまで有効になりません。

Policy は一つの Condition、一つの Permission Set 参照、一つの Rule を持ちます。名前と説明は本人が見分けるための情報であり、認可の根拠に使いません。

| 項目 | 意味 |
| --- | --- |
| Condition | 委譲先となる Workload の条件。MVP では CLI または CLI Session |
| Permission Set | Resource と Operation の組である Permission の不変な集合 |
| Rule | 個別承認なしで委譲する Permit、または具体的な申請への判断を求める ApprovalRequest |
| expiresAt | Policy 自身の期限。null は Policy に期限を設けないことを表す |
| maxGrantDuration | この Policy を根拠にする Grant の最大期間。1〜3600 秒、既定は 600 秒 |

明示的な Deny Rule はありません。どの Policy にも一致しない権限は「委譲されていない」として扱います。Permission Set を保存しただけでも、ログインやペアリングを行っただけでも権限は委譲されません。

## CLI と CLI Session の条件

CLI 条件は、この Human が認証して開始したすべての有効な CLI Workload Session に一致します。将来開始するセッションも対象です。

CLI Session 条件は、本人の現在有効な Workload Session の ID 一つに一致します。Console の Human Session ID や端末名、CLI のローカル保存名ではありません。同じ名前でログインし直しても別の ID となり、以前の Policy は新しいセッションに一致しません。CLI の self 指定も、提案時に実際の Workload Session ID へ解決します。

期限なしの Policy でも、セッションや Grant の期限は延びません。失効したセッションを、Policy によって復活させることもできません。

## 申請ごとの評価（Policy Evaluation）

Broker は署名、セッション、本人の現在の権限、Installation の上限を確認し、Provider が実際に付与する権限を具体的な Resource と Operation の組へ解決します。異なる対象の権限を組み合わせて、本人が持たない権限を作ることはありません。

Policy の評価は、具体的な権限ごとの加算的な和集合です。一つの権限に Permit と ApprovalRequest の両方が一致する場合は Permit を採用します。異なる Policy がそれぞれ支える権限も合算できます。ある Policy の追加によって、すでに委譲された権限が取り消されることはありません。

ただし Provider が必須とする個別承認は、この和集合より優先します。GitHub の Workflow 編集や管理操作を含む Permission Set に Permit を指定した Policy は、作成全体を拒否します。評価時にも必須承認を維持します。

### GitHub トークン申請全体の Decision

権限ごとの評価と、トークン一つを渡せるかの判断は別の責務です。現在の GitHub アダプターは従来の申請・資格情報の通信形式を維持し、次の Decision を申請全体へ返します。

| Decision | 条件 | 処理 |
| --- | --- | --- |
| Permit | 全実効権限が Permit で覆われ、必須承認もない | 申請範囲の Grant を作成する |
| RequireApproval | 全実効権限に委譲の根拠があり、一部に ApprovalRequest または Provider 必須承認がある | 申請全体を本人に提示し、個別承認後に Grant を作成する |
| Deny | 委譲されていない権限、未対応の権限、上限外の権限などを含む | 申請全体を拒否し、例外承認や一部だけの発行は行わない |

必須情報の取得や評価に失敗した場合も発行を止めます。評価失敗は Deny や本人による拒否と区別し、失敗を個別承認で回避しません。

## 申請ごとの承認範囲と発行回数

ApprovalRequest は、その権限を具体的な申請へ含めるたびに本人の判断が必要という Rule です。Policy 作成時の確定は個々の申請への承認を兼ねません。

RequireApproval の Grant は一回の発行に限ります。Permit の Grant は同じ申請範囲で再発行できますが、取得要求ごとに元の根拠を再確認します。新しい対象や操作には新しい申請が必要です。発行回数は GitHub API の操作回数を制限しません。

Grant の期間は、根拠となる Policy の maxGrantDuration と有効期限、セッションの期限、Provider の制約を超えません。Policy が持つ全権限をまとめて渡すこともありません。

## 変更と失効

Policy の内容は変更できません。条件を変える場合は別の Policy を作成し、不要な Policy を本人が明示的に取り消します。新しい Policy の作成が古い Policy を自動的に置き換えたり失効させたりすることはありません。

取り消しは不可逆です。Broker は判断、個別承認、発行、引き渡しで元の根拠の有効性を確認します。Grant が依存する Policy の取り消しや期限切れ、セッション終了、本人や Installation の権限縮小があれば、その根拠に基づく新規発行・再発行・未引き渡し分の取得を止めます。別の Policy を追加しても既存 Grant の根拠へ差し替えません。

引き渡し済みの Credential が利用できなくなる時点は、[Provider の失効条件](credentials.md#失効の意味)に従います。

## 認可判断と監査記録

**現在有効な認可状態、申請内容、評価条件が同じなら、履歴が異なっても Broker は同じ認可判断を行います。** これは #80 の不変条件を、版を持たないモデルへ適用したものです。

現在の認可状態は、有効な Policy と Permission Set、セッション、本人と Installation の現在の権限、具体的な申請への承認を含みます。発行時は Grant の期限と残り発行回数も照合します。過去の作成・取り消しの順序や監査イベントから、許可や取り消しを推定しません。

Decision には、根拠となった Policy ID と、その Policy が支えた具体的な権限を記録します。根拠は決定的に選択し、不要な Policy へ依存させません。Policy の全権限を申請に使ったとみなすこともありません。

監査では、不変な Policy と Permission Set、作成・取り消しを行った Human と Console セッション、時刻、Decision、必要な Request Approval、Grant、各発行を関連付けます。Permit に Request Approval はありません。監査記録の読み出しは認可状態を変更しません。

## 不変条件と責任境界

#80 の不変条件は、特定の版管理方式ではなく、保護すべき振る舞いとして維持します。

| 不変条件 | 保護する責務 |
| --- | --- |
| 有効な委譲の根拠を本人の意思決定まで遡れる | 管理層が作成・受理と本人の監査を原子的に確定し、Decision と Grant が具体的な根拠を保持する |
| 委譲先の権限が本人、申請、Provider の上限を超えない | Provider アダプターが対象と実効権限を解決し、評価器と発行・引き渡し境界が照合する |
| 同じ現在状態と申請から同じ判断を得る | 純粋な評価器が現在の有効なスナップショットだけを評価し、監査の順序に依存しない |
| 確定済みの決定を後から書き換えない | 保存層が Policy・集合・Decision の不変性と、不可逆な取り消し・廃止を保つ |
| 未承認の提案から権限を得られない | 管理層が Console の本人操作と受理時の再検証を必須にする |
| 別セッションや新しい根拠へ Grant を転用しない | 保存・発行境界が元のセッション、受領者、Policy と具体的な権限を再確認する |

検証では正常系だけでなく、未一致、上限縮小、提案の並行受理、元の根拠の取り消し、応答喪失も確認します。実行した証拠と未確認の範囲は、[完了条件](../mvp/acceptance.md)と[検証記録](../mvp/engineering.md)で区別します。

## 複数の申請を通じた影響

本人は、条件に一致する Policy の和集合で、同じセッションから個別承認なしに取得できる範囲を確認します。情報の読み出し元と公開先、変更できるコードと後続ジョブの権限、[別のアクセス手段を作れる操作](../threat-model/scenarios.md#t14-privilege-persistence)も考慮します。

MVP の Broker は、複数の申請を通じたデータ移動や環境全体の権限の組み合わせを自動判定しません。委譲の妥当性と見直しの範囲を判断するのは Human です。
