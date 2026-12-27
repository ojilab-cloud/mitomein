# GitHub での委譲

[MVP](README.md) · [App の登録手順](github-app-registration.md) · [権限ごとの承認方針](permissions.md) · [Credential の管理](../design/credentials.md) · [完了条件](acceptance.md)

MVP では Organization にインストールした GitHub App を利用します。[GitHub が認証する操作主体](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation)は App の Bot です。Mitomein は、実行した Workload、セッションを開始した人、申請ごとの委譲の根拠を記録します。

## 誰の権限で操作するか

| 判断 | 根拠 |
| --- | --- |
| 開発者は誰か | [Google Workspace による本人確認](../design/human.md)。発行者と主体識別子の組で Human を特定する |
| 開発者が Workload に何を委譲できるか | 本人が対象の GitHub アカウントで現に持つ権限を超えないという[委譲権限の上限](../design/delegation.md#操作する権限と委譲する権限) |
| 今回の Workload に何を認めるか | 承認済みの [Delegation Policy](../design/delegation-policy.md) の評価結果と、必要な場合は本人の個別承認 |
| GitHub が App に何を許可しているか | Installation に認められた対象リポジトリと権限。発行できる範囲の上限となる |

[GitHub App の認証方式](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app)のうち、Installation Access Token には開発者個人の GitHub 上の権限が反映されません。App が持つ権限を本人の権限に加算してはいけません。MVP は、本人が連携した Organization の owner である場合だけに対応します。申請時と発行・再発行時に、Broker は連携した GitHub user ID と組織 ID から現在の名前を解決し、GitHub API で両方の ID と active な admin membership を照合します。本人連携の解除、組織からの脱退、降格、確認不能のいずれでも発行を止めます。一般メンバーのリポジトリごとの権限には未対応です。

この照合には、申請したリポジトリだけをすべて指定し、Metadata と Members の読み取りに絞った確認用 Installation Access Token を使います。Broker はこのトークンを Workload に渡さず、確認後に失効を要求します。実際の操作主体は App なので、本人と Bot で異なる Ruleset の例外など、操作単位の制約まで同一とは限りません。

Google Workspace の認証を必須にできるのは Mitomein 経由の委譲です。GitHub の Web UI、個人のトークン、SSH 鍵を使った直接アクセスには GitHub 側の設定が適用されます。

## 本人連携と組織連携

Console の GitHub 本人連携は、Google Workspace で確認した Human と、導入時に登録した本人の GitHub user ID を対応付けます。Broker は GitHub App の Web 認可で取得した `/user` の不変 ID と照合し、一致した場合だけ連携済みにします。App のインストールは不要です。この連携だけで個人の GitHub 権限を委譲したとは扱いません。

本人は Console の本人欄の「解除」で、GitHub で再認可せずに本人連携を解除でき、Broker は操作者と時刻を監査に残します。本人連携の解除は既存の組織連携・委譲・Grant を変更しません。組織の新規連携と再連携には本人連携が必要ですが、自分が作成した組織連携の解除は本人連携を外した後も可能です。Console の本人欄には期待 ID を表示せず、未連携時は見出し、未連携、連携ボタンだけを表示します。登録済み期待 ID と Broker の照合条件は変えません。

組織の新規連携と再連携では、本人連携済みの Human が新しい GitHub OAuth 認可で本人 ID の一致と対象組織の active な admin membership を示し、callback 成功時だけ確定します。取得した User Access Token は保存せず、各認可で個別失効を一度だけ試み、失効結果を判断の結果と別に記録します。

組織の解除は、作成者本人が現在の Console セッションで対象の組織を開き、「解除」を選んで確認画面で確定します。GitHub 再認可や画面遷移は行いません。Broker は同一オリジンの JSON 操作を必須とし、対象 binding ID、作成者、未解除状態、有効な本人 Console セッションを更新時に照合し、解除と監査を原子的に記録します。他人の連携、解除済み ID、再連携後の別 binding は解除できません。停止・削除済みや未検出の Installation でも、自分の連携は解除できます。

組織連携を行う運用構成では、本番の結果に基づき App に `members: read` を追加し、導入先組織が承認します。[登録手順](github-app-registration.md#3-console-の本人連携と組織連携)に従い、App 定義の変更と追加権限の承認を分けて確認します。これは GitHub API 一般の必須要件を示さず、操作者の admin membership の確認も代替しません。

通常一覧には連携済み組織だけを表示します。未連携の有効な Installation は「組織を連携」を開いたときだけ候補に表示し、初回連携と再連携に使います。解除後は通常一覧から外れ、再読込後も表示しません。検出は Webhook と定期同期に任せ、Setup URL の `installation_id` は使いません。検出しただけでは信頼の起点にならず、連携しても委譲権限・Policy・Grant は作られません。解除後は新規の申請・発行を止めますが、発行済みトークンは別途失効するか期限に達するまで残り得ます。

本人連携だけの配布は `github-link`、CLI・申請・発行を含めない組織連携と Queue 同期は [`github-org`](deploy-github-org.md)、発行を含む配布は `github-issuance` を使います。[App 登録手順](github-app-registration.md#3-console-の本人連携と組織連携)に Callback URL、秘密、期待 ID と実環境の確認手順をまとめています。本人連携は組織の新規連携と再連携の操作者に必要であり、既に連携された組織への通常の権限申請者には必須にしません。

## 発行用の二つの認証情報

| 認証情報 | 用途 | 保持する主体 |
| --- | --- | --- |
| GitHub App の秘密鍵 | GitHub に対して App として認証するための JWT に署名する | Broker |
| Installation Access Token | 承認された範囲で GitHub の API を利用する | 発行時の Broker と、引き渡し先の CLI・対象プロセス |

GitHub は [App の JWT 署名に RS256 を要求](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app)します。この方式は GitHub との接続に限定します。

## 組織内のリポジトリをまとめて指定する

[Permission Set](permission-sets.md) の Resource に組織の全リポジトリを指定し、必要な Operation を選びます。対象には現在のリポジトリと、今後その組織に作成・移管されるリポジトリを含みます。集合だけでは委譲は成立せず、その集合を参照する Policy の Condition と Rule を本人が Console で確認して作成します。作成が最終承認であり、版や追加の承認段階はありません。CLI からの要求は本人が受理するまで提案です。

Broker は申請した全リポジトリの所有組織を GitHub で確かめ、集合の対象を申請の具体的なリポジトリへ解決します。複数の Policy を具体的な権限ごとに合算し、同じ権限では Permit が ApprovalRequest より優先します。ただし Provider 必須承認は省略できず、未委譲・上限外の権限があれば申請全体を拒否します。Grant とトークンは申請したリポジトリに限定され、組織単位の指定を GitHub に送ることはありません。組織自体の管理操作は別の Resource として扱います。

## 発行範囲の決め方

発行には三つの条件があります。対象が App のインストール先でアクセス可能であること、Human にその範囲を委譲する権限があること、今回の Grant がその範囲を許可していることです。

Broker は権限を明示し、リポジトリを対象とする場合はその一覧も指定します。[GitHub の発行仕様](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)では、省略した項目は App のインストールに認められた全範囲に広がり得ます。空の申請、解決できない対象、未対応の権限を拒否します。組織の管理権限は組織単位で評価し、リポジトリへの付随的なアクセスも照合します。

対象の信頼の起点は、Human の明示的な判断を保存した D1 の `github_installation_bindings` です。申請の installation ID と組織 ID に一致する未解除の連携を必要とします。1 申請は重複のない 1〜10 件のリポジトリ ID に限ります。連携がなければ対象解決は失敗し、承認画面に出しません。連携だけで委譲権限や Policy、Grant は作られません。

申請時と発行時には、未解除の連携を確認し、App JWT による `GET /app/installations/{installationId}` を行います。組織・installation の ID と種別 Organization の一致、停止されていないこと、要求権限を installation が持つことを確かめます。承認前に確認用トークンは作りません。リポジトリごとの GET は行わず、Installation に含まれることは GitHub が発行時に強制します。

承認後の本発行では、応答のリポジトリ ID 集合と権限を Grant と厳密に照合し、全リポジトリの所有者 ID が申請の組織 ID と等しいことを必須にします。名前は照合しません。所有者 ID の欠落や不一致でもトークンを引き渡さず失効を要求します。移管・再インストールで ID が変わる場合は新しい申請が必要です。停止・削除後も連携は自動解除せず、実時間の確認で新規発行を止めます。GitHub のリダイレクトは追わず、失敗・不正応答・タイムアウト時も対象を利用不可にします。

Broker は [権限ごとの承認方針](permissions.md) に基づき、発行前に承認範囲を確かめ、発行結果とも照合します。権限が意図せず広がる場合、必要な範囲を満たせない場合、実効権限を確認できない場合はトークンを引き渡しません。

## CLI への引き渡し

CLI は [GitHub CLI の環境変数による認証](https://cli.github.com/manual/gh_help_environment) を利用し、対象コマンドの起動時にトークンを渡します。親シェルや GitHub CLI の永続的なログイン情報には保存しません。発行に失敗した場合、既存の個人用資格情報でコマンドを続行させません。

直接受け取ったプロセスはトークンを読み出せます。そこから起動される子孫プロセスにも環境変数が引き継がれ得ます。対象コマンドの指定だけで、そのコマンド以外からの利用を防ぐことはできません。

GitHub CLI の各操作が内部で要求する権限は異なります。対応範囲を実際のコマンドで検証し、権限不足の際は理由を提示します。追加の権限が必要な場合は新たに申請し、Broker が改めて判断します。

Git の Push には Git 自身の認証経路があります。[HTTPS の Git 認証](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation)で Installation Access Token を使う場合、通常の Push には事前承認を適用できます。Workflow ファイルを変更する場合は、必要な権限を改めて申請し、本人の個別承認を受けます。GitHub CLI にトークンを渡しただけで、端末上のすべての Git 操作を制御できるとは限りません。

## 承認画面と終了処理で伝える限界

| 項目 | GitHub が提供する範囲 |
| --- | --- |
| 期限 | 発行から 1 時間。任意の短い期限は発行時に指定できない |
| 早期失効 | [発行済みトークン自身を使って失効を要求](https://docs.github.com/en/rest/apps/installations#revoke-an-installation-access-token)できる |
| 利用回数 | トークンに API 呼び出し回数の上限を設定できない |
| 操作の範囲 | 対象リポジトリと GitHub の権限単位に従う。申告された目的や単一操作に固定できない |

コマンドの成功・失敗にかかわらず、終了を検知したら早期失効を要求します。端末の停止や通信断により処理できない場合は、発行時の期限までトークンが有効な可能性があります。コマンドの実行結果と失効結果を別々に通知します。事前承認を使う場合も、CLI でトークンの期限と失効結果を確認できるようにします。

## 事故後にどこまでたどれるか

Broker の発行記録からは、許可された範囲、受領者、申請と承認の根拠を確認できます。GitHub 上の同じ Bot 名と時刻だけでは、並行する複数の発行のうちどれが使われたかを断定できません。

[GitHub Enterprise Cloud の監査ログ](https://docs.github.com/en/enterprise-cloud@latest/admin/monitoring-activity-in-your-enterprise/reviewing-audit-logs-for-your-enterprise/identifying-audit-log-events-performed-by-an-access-token)では、対象のイベントにトークンのハッシュが含まれる場合があります。実際に照合できる範囲は、利用するプラン、イベント、発行側で保持する情報によって変わります。トークンを特定できても、受領したプロセス以外が利用した可能性は残ります。

[導入効果の評価](../threat-model/evaluation.md)では、発行から委譲の根拠までたどれる範囲と、外部操作から発行を特定できる範囲を別々に確かめます。
