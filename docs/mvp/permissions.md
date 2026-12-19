# GitHub の権限ごとの承認方針

[MVP](README.md) · [GitHub での委譲](github.md) · [Delegation Policy](../design/delegation-policy.md) · [完了条件](acceptance.md)

Broker は、組織の管理者が対象者とリソースごとに委譲を認めた範囲で、申請全体を評価します。通常の開発や既存の Workflow の実行は、事前承認の条件を満たせば許可します（Permit）。Workflow の編集とリポジトリ・組織の管理には個別承認を求めます（Require Approval）。委譲範囲を超える申請や許可の根拠がない申請は拒否します（Deny）。

## 何を基準に分類するか

Broker が取得するのは、組織にインストールした Mitomein 用 GitHub App の Installation Access Token です。GitHub Actions がジョブに提供する [GITHUB_TOKEN](https://docs.github.com/en/actions/concepts/security/github_token) とは、発行の契機と権限の設定元が異なります。

[GitHub App の発行 API](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app) では、アクセスするリポジトリと権限の種類・レベルを指定できます。[OAuth の admin:org](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps) に相当する操作も、組織設定、メンバー管理など複数の権限に分かれます。

下表は MVP の分類です。各権限で実際に可能な操作は [GitHub の権限表](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps) で確認します。コマンド名や本人が意図した操作だけで判断せず、付随する操作と追加で必要な権限も評価します。

## 事前承認を適用できる開発作業

| GitHub App の権限 | 対象となる作業 | 承認範囲を決めるときの注意点 |
| --- | --- | --- |
| Metadata（metadata、read のみ） | リポジトリの基本情報の参照 | リポジトリ権限を含む申請には明示的に含め、委譲権限と Policy の対象にもする |
| Checks（checks、read のみ） | チェック実行・結果の参照 | チェックの作成・更新は未対応 |
| Commit statuses（statuses、read のみ） | コミットの状態の参照 | 状態の作成・更新は未対応 |
| Contents（contents） | コードの参照、Push、マージ | 書き込みを許可するとファイルの更新・削除や参照先の変更も可能になる |
| Pull requests（pull_requests） | PR の参照・作成・更新、レビュー | [PR の作成とマージ](https://docs.github.com/en/rest/pulls/pulls)には異なる権限が必要。マージには Contents の書き込みが必要 |
| Issues（issues） | Issue の参照・作成・更新、コメント | ラベルや担当者などの変更も権限の範囲に含まれる |
| Actions（actions） | [既存の Workflow の実行](https://docs.github.com/en/rest/actions/workflows)、再実行、成果物の管理 | 起動するジョブが利用できる権限や、呼び出せる処理の範囲を事前に確認する |

Metadata、Checks、Commit statuses は読み取りだけを扱い、write を含む申請は全体を Deny にします。リポジトリ権限を含む申請で metadata:read が欠けている場合も Deny にし、Broker が補いません。発行応答は metadata を含めて Grant と完全一致で照合し、未申請の追加権限があれば引き渡さず失効を試みます。組織権限だけの申請に metadata を自動追加することもありません。これらの分類は実 GitHub の応答や各 gh コマンドの最小権限を検証した結果ではありません。

管理者は対象リポジトリごとに必要な権限を選び、読み取りで足りる場合は読み取りだけを認めます。通常の Push や既存の Workflow を実行するために発行するトークンには、Workflows の書き込み権限を付けません。

### 事前承認を決める前に確認する操作

[下流への波及や業務停止](../threat-model/scenarios.md)を防ぐため、管理者は対象リポジトリの保護設定と、同じ権限で可能な操作を照合します。

- **Contents の書き込み** は、通常の Push に加え、[リリースの作成](https://docs.github.com/en/rest/releases/releases#create-a-release)や[更新](https://docs.github.com/en/rest/releases/releases#update-a-release)にも使われます。公開された成果物がどの経路で利用者に届くかを確認します。
- **Actions の書き込み** は、既存の Workflow の実行に加え、[Workflow の無効化](https://docs.github.com/en/rest/actions/workflows#disable-a-workflow)や[成果物の削除](https://docs.github.com/en/rest/actions/artifacts#delete-an-artifact)にも使われます。検証や復旧に及ぶ影響を確認します。
- **Workflow の再実行** には、[初回の起動者の権限と当時のコミット・参照](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)が使われます。再実行を要求する主体と、ジョブが使える権限を分けて評価します。

付随する操作を制限できず、その全範囲を委譲する根拠もない場合は、本人が申請の目的を承認しても発行しません。

## 個別承認が必要な作業

| GitHub App の権限 | 主な操作と影響 |
| --- | --- |
| Workflows（workflows） | Workflow ファイルの作成・変更・削除。[Git 経由の編集](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app)では Contents の書き込み権限と合わせて審査する |
| Repository Administration（administration） | リポジトリ設定、Collaborator、Deploy Key、ブランチ保護、Rulesets、Actions の許可設定、リポジトリの削除 |
| Organization Administration（organization_administration） | 組織設定、既定のアクセス権、組織の Rulesets、Actions の利用ポリシー、組織の削除 |
| Members（members） | 組織メンバーとチームの管理 |
| Secrets（secrets、organization_secrets） | リポジトリや組織の Actions Secrets の登録・更新・削除 |
| Webhooks（repository_hooks、organization_hooks） | イベントの送信先や購読対象の変更 |
| Self-hosted Runners | 組織では organization_self_hosted_runners、[リポジトリでの登録](https://docs.github.com/en/rest/actions/self-hosted-runners)には Administration の書き込みを使う |

Workflows の書き込み権限または管理権限を含む申請は、委譲可能な範囲でも本人の個別承認が必要です。禁止された権限や未対応の権限を含む場合は全体を拒否します。組織に対する権限の効力を、指定したリポジトリだけに限定できるとは扱いません。

## Workflow の編集を承認するとき

Workflow の変更は、将来のジョブの起動条件、実行するコード、利用する認証情報に影響します。CLI でログインした本人は、対象リポジトリ、目的、要求された実効権限と、変更後のジョブが利用し得る権限を Console で確認します。

一つの Push に通常の変更と Workflow の編集が含まれる場合は、申請全体を個別に審査します。通常の Push 用の Grant に権限を追加することはできません。個別承認に基づいて発行できるトークンは一つです。直接渡したトークンを特定の差分や一回の Push に限定する保証はありません。

Broker が確認できるのは申請内容と発行する権限の範囲です。Workflow 変更を伴う PR のマージなど、操作名だけで必要な権限を確定できない場合は、対象の変更と GitHub 側の保護設定も確認します。個別承認を経ずに編集できる経路が残る場合は、その経路に事前承認を適用しません。

## 目的より広い権限を要求されるとき

GitHub ではリポジトリの設定変更と[リポジトリの削除](https://docs.github.com/en/rest/repos/repos#delete-a-repository)が同じ Administration の書き込み権限に含まれます。組織設定の変更と[組織の削除](https://docs.github.com/en/rest/orgs/orgs#delete-an-organization)にも同様の関係があります。

設定変更だけを承認しても、直接渡したトークンの用途は固定できません。削除を含む実効権限を委譲できない場合は発行を拒否します。委譲できる場合も、Console で対象と付随する権限を本人に示し、全範囲について明示的な承認を求めます。

## 委譲の可否を判断するときに考慮する影響

- **アクセス権と鍵** — Console は、実効権限に Deploy Key の登録や Collaborator の追加が含まれる場合、[トークン失効後も別の手段でアクセスが続き得ること（T14）](../threat-model/scenarios.md#t14-privilege-persistence)を示します。本人はこれらの操作も含めて、申請された権限を Workload に委譲してよいか判断します。
- **Workflow の実行経路** — 変更した Workflow や実行されるコードは、将来のジョブで Secrets、外部サービスの権限、Runner の環境を利用し得ます。[Actions の権限と Secrets](https://docs.github.com/en/actions/reference/security/secure-use)、実行条件、[ブランチ保護や Rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets) が審査の対象です。

既存の Workflow がリポジトリ内のスクリプトを実行する場合、通常の Push でもジョブの挙動が変わります。管理者は Contents や Actions を事前承認するときにも、実行されるコードと利用可能な認証情報を確認します。

管理者は対象リポジトリごとに、承認の前提となる保護設定と外部の信頼関係を確認します。前提が変わったときは該当する Policy を停止し、再評価します。MVP の Broker が直接制御するのは CLI 向けの発行と引き渡しまでです。[ジョブが実行時に必要とする権限を Mitomein に申請する仕組み](../extensions/github-actions.md)は将来の拡張です。
