# 要求・定義・定理・仮定の対応

[対象仕様の版と読み順](README.md) · [仮定と対象外](ASSUMPTIONS.md) · [定理の意味](INVARIANTS.md)

要求の基点は #80 の INV-01〜05 と、#60 の発行契約です。以下は単一 Policy の DA 発行モデルについての対応です。#86 の複数 Policy 評価器、署名、交換、実装との一致へ証明範囲を広げません。

## 要求から定理へ

| ID | #60 の要求 | `Delegation.lean` の局所規則 | `Proofs.lean` の公開定理 | 外部の仮定 |
| --- | --- | --- | --- | --- |
| INV-01 | 初回の委譲元は Human。親 Workload から子への再委譲。承認根拠と判断を追跡する | `PolicyGranted`、`ApprovalGranted`、`IssueAllowed`、`Edge`、`Step` | `inv01_trace`、`inv04_approval`、`ancestors_recorded`、`record_rank` | A-01〜05 |
| INV-02 | 委譲可能範囲、適用 Policy、必要な個別承認、親の範囲を確認する | `Atom`、`Within`、`scopeOK`、`approvalOK`、`Edge` | `inv02_no_amplification`、`inv02_source_policy`、`inv02_origin_bound` | A-01〜05、07 |
| INV-03 | 満了は発行時刻＋短い TTL と、承認・セッション・親などの最小期限。既存の延長をしない | `expiry`、`timeOK`、`ttlOK`、`identityOK`、`Step.advance` | `inv03_interval`、`inv03_exact_expiry`、`inv03_ttl_bound`、`records_preserved_steps` | A-01、05、06、08 |
| INV-04 | Policy と必要な個別承認を発行の都度再評価。同じ申請・対象・操作・受領者・方式に束縛する | `HumanAction`、`policyMatches`、`policyLive`、`approvalLive`、`approvalOK`、`evidenceOK` | `inv04_approval` の `Provenance`。発行状態の番号・時刻、実際の履歴、先行する具体的な Human 確定操作を含む | A-01〜05 |
| INV-05 | 自身と全祖先の個別承認・Policy の撤回後、それに依存する新規発行を禁止。撤回前の発行事実と期限は維持 | `Interpretation`、`requiredApprovals`、`requiredPolicies`、`Step.revoke` | `inv05_ancestor_evidence`、`inv05_no_issue_after_revocation`、`inv05_policy_after_revocation`、保存定理群 | A-03、05、06。採用規則は `ancestorEvidence` |

A-01〜08 の内容は [ASSUMPTIONS.md](ASSUMPTIONS.md) の同じ ID から辿れます。発行時のローカル認証・権限入力が真正であることと、その入力から履歴全体に不変条件が導けることを区別します。

## 定理から証明構造へ

| 証明要素 | 対応する性質 |
| --- | --- |
| `certified` | 空の状態と各一段遷移についての帰納法で、各記録の局所条件と親の証拠を構成する |
| `Certified.permissions`、`Certified.intervals` | 親の包含と帰納仮説を推移律で合成する。任意の深さに対する INV-02・03 |
| `issuance_witness` | 各記録が実際に発行された到達可能状態と、その発行から最終状態までの経路 |
| `policy_witness`、`approval_witness` | 根拠が Human の具体的な内容確定を経た状態と、発行までの順序 |
| `Trace`、`Provenance` | 任意に選んだ仮の状態ではなく、上記の実際の発行・確定履歴への束縛 |
| `DependsOn`、`DependsOnPolicy` | 独立に記述した「自身または構造的祖先の根拠」という性質 |
| `approval_dependencies_complete`、`policy_dependencies_complete` | 上記の構造的依存と、発行規則が再帰走査するリストの完全性・健全性の同値 |
| `Steps` と `inv05_no_issue_after_revocation` | 任意の有限な後続遷移列についての帰納法で、撤回後の新規発行を排除 |
| `record_ids_distinct`、`policy_ids_distinct`、`approval_ids_distinct` | 到達可能な全状態で ID の重複がない |
| 各 `*_preserved_steps` | 発行記録、Policy、Approval、撤回事実を任意の後続履歴で保存 |

## 具体的な履歴と境界

すべて [Examples.lean](Examples.lean) の名前付き定理です。正常系は非空の権限を持ち、実際の `Step` と `Reachable` で構成します。

| 要求する観測 | 定理 |
| --- | --- |
| 個別承認による初回発行 | `root_reachable`、`root_allowed` |
| 事前承認による初回発行 | `preapproved_initial_issue` |
| 同一個別承認から異なる ID で複数発行 | `same_approval_multiple_issues` |
| Human → W1 → W2 → W3、権限 3 → 2 → 1 | `multiple_redelegations_reachable`、`strict_permission_attenuation` |
| 再委譲を許可した承認から、非再委譲へ狭める | `approved_redelegation_can_be_narrowed` |
| 承認期限の直前に発行し、期限へクランプ | `last_moment_issuance` |
| #80 の時刻 0 承認・1 親発行・2 撤回・3 子申請 | `revoked_prefix_reachable`、`local_counterexample_reachable`、`ancestor_interpretation_refuses_counterexample` |
| 撤回後も親の記録と満了 6 が不変 | `revoked_parent_unchanged` |
| 祖父の承認を撤回した後の孫申請 | `grandparent_revocation_reachable`、`grandparent_revocation_refused` |
| 中間祖先の個別承認を撤回した後の孫申請 | `middle_ancestor_revocation`、`middle_ancestor_revocation_refused` |
| 祖先 Permit Policy の取り消し：弱い二案は許可、強い案は拒否 | `ancestor_policy_revocation_reachable`、`ancestor_policy_revocation_comparison` |
| 同時刻の撤回 → 発行拒否と、発行 → 撤回成功 | `same_time_revoke_before_issue`、`same_time_issue_before_revoke` |
| 期限ちょうどを拒否 | `deadline_prefix_reachable`、`exact_deadline_refused` |
| 親が再委譲を禁止 | `stop_prefix_reachable`、`redelegation_forbidden_refused` |
| 親超過の権限、Human の権限喪失 | `excess_permission_refused`、`human_authority_loss_refused` |
| 個別承認不足・別申請・受領者・方式の差し替え | `missing_individual_approval_refused`、各 `different_*_refused` |
| 本文に未確認の変更、過大 TTL、空権限 | `unconfirmed_content_refused`、`excessive_ttl_refused`、`empty_permissions_refused` |
| 主体不連続だけを拒否。他の発行条件は成立 | `other_delegator_prefix_reachable`、`discontinuous_delegator_isolated`、`discontinuous_delegator_refused` |

## #80 完了条件との対応

| 完了条件 | 成果物と検証 |
| --- | --- |
| 対象仕様、用語、読み順、クリーン実行 | [README.md](README.md)、固定版 Docker ビルドと秘密不要の隔離実行 |
| 要求・定義・定理・仮定を相互参照 | この文書、[INVARIANTS.md](INVARIANTS.md)、[ASSUMPTIONS.md](ASSUMPTIONS.md) |
| INV-01〜05 と実際に成立する発行履歴 | `Proofs.lean` の公開定理と `Examples.lean` の `Reachable` 証人 |
| 祖先撤回、期限、禁止・超過・不足を再現 | 上表の正常・拒否対照。祖先の個別承認と Policy のいずれを撤回しても拒否 |
| Lean・依存固定、CI、未承認公理と不完全証明を拒否 | `lean-toolchain`、`lean-release.sha256`、`Dockerfile`、`Audit.lean`、`check.py`。専用ワークフロー案 `.github/workflows/formal.yml` は追加承認待ちで未導入。Docker での直接検証は導入前でも可能 |

ローカルの Docker 検証と、今後 CI が導入された場合の成功は、モデルの証明項が再検査できる証拠です。自然言語との意味対応、外部の仮定が実装で満たされること、未決事項の選択まで機械的に保証するものではありません。
