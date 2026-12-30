# 脅威モデルが前提にする外部の事実

[外部知識](README.md)

[脅威モデル](../requirements/threat-model/index.html)と[脅威シナリオ](../requirements/threat-model/scenarios.html)が根拠に使う、第三者の製品の挙動と事故報告をまとめる。どの脅威を想定し、何を軽減するかは脅威モデルが定める。

## 根拠の読み方

各項目は移行元の文書が示した公開文書を出典とする。自分で観測した結果は含まない。移行元は出典を確認した日付を記録していないため、確認日は「記録なし」とする。判断に使う前に、出典の現行版を確認する。

| 移行元（`9fa28f6` 時点） | 最終変更 |
| --- | --- |
| `docs/threat-model/README.md` | 2026-12-14（`1803250`） |
| `docs/threat-model/scenarios.md` | 2026-12-27（`560bccc`） |

移行元の最終変更日は確認日の代わりにならない。Installation Access Token の期限は [GitHub の仕様と挙動](github.md#installation-access-token)が扱う。

## 製品の挙動

| ID | 事実 | 出典 | 確認日 | 使う項目 |
| --- | --- | --- | --- | --- |
| K-01 | GitHub CLI の標準ログインは通常、OS の資格情報ストアを使う | [GitHub CLI マニュアル：gh auth login](https://cli.github.com/manual/gh_auth_login) | 記録なし | 想定する環境と評価の境界 |
| K-05 | Deploy Key に有効期限はない | [GitHub Docs：Deploy Key の管理](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys) | 記録なし | T14 |
| K-06 | Installation Access Token で登録した Deploy Key は、GitHub App をアンインストールしても残る | [GitHub Docs：Deploy Key の REST API](https://docs.github.com/en/rest/deploy-keys/deploy-keys) | 記録なし | T14 |

## 事故報告と脅威の整理

| ID | 事実 | 出典 | 確認日 | 使う項目 |
| --- | --- | --- | --- | --- |
| K-02 | GitHub は Shai-Hulud の報告で、侵害されたパッケージが複数種類の認証情報を盗み得たことを示した | [GitHub Blog：npm サプライチェーンの保護計画](https://github.blog/security/supply-chain-security/our-plan-for-a-more-secure-npm-supply-chain/) | 記録なし | T01〜T04 |
| K-03 | OWASP は、過剰な権限と自律性のリスクを Excessive Agency として整理している | [OWASP：LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | 記録なし | T05〜T09、T17 |
| K-04 | GitHub は OAuth トークン流出の調査で、非公開リポジトリの取得が他サービスの秘密の流出につながったことを報告した | [GitHub Blog：OAuth トークン流出に関する npm のセキュリティ更新](https://github.blog/news-insights/company-news/npm-security-update-oauth-tokens/) | 記録なし | T10〜T13 |
