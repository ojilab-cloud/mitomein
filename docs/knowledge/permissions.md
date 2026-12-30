# GitHub App の権限が及ぶ操作

[外部知識](README.md)

GitHub App の権限ごとに、同じ権限で可能になる操作と、発行されるトークンの性質をまとめる。Mitomein がどの権限を事前承認、個別承認、拒否に分類するかは[権限ごとの承認方針](../requirements/permissions/index.html#classification-basis)が定める。Installation Access Token の期限や失効などの仕様は [GitHub の仕様と挙動](github.md)にある。

## 根拠の読み方

各項目は移行元の `docs/mvp/permissions.md`（`9fa28f6` 時点。最終変更は 2026-12-27 の `a190752`）が示した GitHub の公式文書を出典とする。移行元は出典を確認した日付を記録していない。最終変更日は確認日の代わりにならない。移行時に出典を再確認していない。

出典の欄が「記載なし」の項目は、移行元が出典を示さずに記した内容である。実 GitHub の応答と、各 gh コマンドの最小権限は、この文書の範囲では確認していない。

<a id="token-kinds"></a>

## トークンの種類と発行時の指定

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| `GITHUB_TOKEN` との違い | GitHub Actions がジョブに提供する `GITHUB_TOKEN` は、GitHub App の Installation Access Token とは発行の契機と権限の設定元が異なる | [GITHUB_TOKEN](https://docs.github.com/en/actions/concepts/security/github_token) | 記録なし |
| 発行時の指定 | Installation Access Token の発行 API では、アクセスするリポジトリと、権限の種類・レベルを指定できる | [Create an installation access token for an app](https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app) | 記録なし |
| `admin:org` との対応 | OAuth の `admin:org` に相当する操作は、GitHub App では組織設定、メンバー管理など複数の権限に分かれる | [Scopes for OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps) | 記録なし |
| 権限と操作の対応 | 各権限で実際に可能な操作は GitHub の権限表で確認する | [Permissions required for GitHub Apps](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps) | 記録なし |
| 書き込みと読み取り | 書き込みレベルのトークンは読み取りもできる | 記載なし | 記録なし |

<a id="development-permissions"></a>

## 開発作業の権限に付随する操作

| 権限 | 同じ権限で可能になる操作 | 出典 | 確認日 |
| --- | --- | --- | --- |
| Contents（書き込み） | ファイルの更新と削除、参照先の変更 | 記載なし | 記録なし |
| Contents（書き込み） | リリースの作成と更新 | [Create a release](https://docs.github.com/en/rest/releases/releases#create-a-release)、[Update a release](https://docs.github.com/en/rest/releases/releases#update-a-release) | 記録なし |
| Pull requests | PR の作成とマージには異なる権限が必要である。マージには Contents の書き込みが必要である | [Pulls](https://docs.github.com/en/rest/pulls/pulls) | 記録なし |
| Issues | ラベルや担当者などの変更も権限の範囲に含まれる | 記載なし | 記録なし |
| Actions | 既存の Workflow の実行 | [Workflows](https://docs.github.com/en/rest/actions/workflows) | 記録なし |
| Actions（書き込み） | Workflow の無効化 | [Disable a workflow](https://docs.github.com/en/rest/actions/workflows#disable-a-workflow) | 記録なし |
| Actions（書き込み） | 成果物の削除 | [Delete an artifact](https://docs.github.com/en/rest/actions/artifacts#delete-an-artifact) | 記録なし |

<a id="workflow-rerun"></a>

## Workflow の再実行

| 事項 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| 再実行に使われる権限 | Workflow の再実行には、初回の起動者の権限と、当時のコミット・参照が使われる | [Re-running workflows and jobs](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs) | 記録なし |

<a id="administrative-permissions"></a>

## Workflow の編集と管理の権限

| 権限 | 内容 | 出典 | 確認日 |
| --- | --- | --- | --- |
| Workflows | Git 経由で Workflow ファイルを編集するには、Contents の書き込み権限も要る | [Choosing permissions for a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app) | 記録なし |
| Repository Administration（書き込み） | リポジトリの設定変更とリポジトリの削除が同じ権限に含まれる | [Delete a repository](https://docs.github.com/en/rest/repos/repos#delete-a-repository) | 記録なし |
| Organization Administration（書き込み） | 組織設定の変更と組織の削除が同じ権限に含まれる | [Delete an organization](https://docs.github.com/en/rest/orgs/orgs#delete-an-organization) | 記録なし |
| Self-hosted Runners | 組織での登録は `organization_self_hosted_runners`、リポジトリでの登録は Administration の書き込みを使う | [Self-hosted runners](https://docs.github.com/en/rest/actions/self-hosted-runners) | 記録なし |

<a id="workflow-execution"></a>

## Workflow の実行経路の審査で参照する文書

移行元は次の文書を審査の対象への参照として示し、内容の要約は記していない。

| 審査の対象 | 出典 | 確認日 |
| --- | --- | --- |
| Actions の権限と Secrets | [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) | 記録なし |
| ブランチ保護と Rulesets | [Available rules for rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets) | 記録なし |
