# Permission Set の管理と委譲

[委譲ポリシー](../design/delegation-policy.md) · [GitHub での委譲](github.md) · [CLI での操作](cli-presets.md)

Permission Set は、同じ Provider の権限と水準を組み合わせた集合です。名前を付けて保存したものを Preset と呼びます。Preset には誰に、どのリソースに対して、どの条件で委譲するかを含めません。本人が Policy の版を承認したときに初めて、その条件で申請を評価できるようになります。

## GitHub の権限を確認する

Broker は本人が連携した組織の Installation を GitHub に照会します。複数の組織がある場合、一覧には権限ごとに最も高い水準を表示します。特定の組織でその水準を利用できるとは限りません。Broker は申請時と発行直前に対象の Installation と本人の現在の権限を確認します。GitHub App の設定を広げても、承認済みの Policy は変わりません。

一覧のうち、Mitomein が対象の種類と承認条件を判定できない権限は委譲できません。App のユーザー権限は Installation による委譲の対象外です。リポジトリと組織の権限は別々の Preset にします。

## 組み込み Preset

| 名前 | 用途と含まれる水準 |
| --- | --- |
| `repository-reader` | Metadata と Contents の読み取り |
| `repository-writer` | Metadata の読み取りと Contents の書き込み |
| `pull-request-manager` | Metadata と Contents の読み取り、Pull requests の読み書き |
| `issue-manager` | Metadata の読み取り、Issues の読み書き |
| `actions-operator` | Metadata、Checks、Statuses の読み取り、Actions の読み書き |
| `developer` | 上記の全操作。Workflow ファイルを変更するための Workflows は含まない |
| `workflow-editor` | Workflows の書き込みだけ。個別承認が必須 |

Policy は水準を区別します。書き込みを許可するルールだけでは、読み取りとして申請した操作に一致しません。GitHub の書き込みトークン自体が読み取りも可能なこととは別です。リポジトリの申請には Metadata の読み取りも必要です。Workflow ファイルを変更する場合は、Metadata の読み取り、Contents と Workflows の書き込みをすべて申請し、今回の申請全体について本人の承認を受けます。

## 作成、変更、削除

Console の「Permission Set 管理」で、新規作成するか既存の Preset を複製します。名前は英小文字で始め、英小文字、数字、ハイフンで計63文字以内にします。権限と水準を選び、内容を確認して保存します。組み込み Preset を直接編集することはできません。

CLI は署名付きセッションから変更を提案できます。本人が Console で提案を確認して保存するまで Preset は変わりません。提案は15分後に一覧から消えます。同じ名前の提案を送ると以前の提案と入れ替わります。表示中の内容は自動で差し替えません。

カスタム Preset を更新すると新しい版ができます。別の画面ですでに更新されていた場合は一覧を読み直してください。削除すると選択肢から外れますが、以前の版は残り、名前を再利用することはできません。「Permission Set の利用状況」で参照元を確認できます。**委譲を止めるときは Preset を削除するのではなく、対象の Policy を取り消してください。**

## Policy に適用する

「ポリシーを作成」の「Permission Set を適用」で、Preset、対象、効果を選び、下書きに追加します。対象の `repository` は単一リポジトリ、`repositories` は組織の現在・将来の全リポジトリ、`organization` は組織に対する操作です。全リポジトリの書き込みを選ぶと、今後作成・移管される非公開リポジトリにも適用されます。

下書きを保存すると、指定した Preset の版と展開した各ルールが固定されます。更新版を使うには Policy の下書きで古い参照と不要なルールを外し、新版を適用します。「未承認」で権限、対象、効果、期間の差分を確認してから承認してください。Broker が発行するトークンは、Preset 全体ではなく、許可された申請の対象と権限に限定されます。
