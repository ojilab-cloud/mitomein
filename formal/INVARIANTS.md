# 不変条件と定理の読み方

[対象と再検証](README.md) · [仮定](ASSUMPTIONS.md) · [要求対応](TRACEABILITY.md)

空状態から `Reachable` が定める任意の有限履歴を対象とします。`Step.issue` は一段の包含・親の既発行性・当該発行の根拠を検査します。INV-02・03 の全祖先包含を発行条件には置きません。INV-05 には、自身と全祖先の個別承認と Policy を確認する `ancestorEvidence` を採用します。この規則について、構造的な祖先依存の完全性と、任意の後続履歴で新規発行を防ぐことを証明します。

## INV-01：Human の判断までの実際の発行来歴

`inv01_trace` は各記録について `Trace e m final c` と、全祖先が同じ最終状態の発行記録に存在することを返します。`Trace` は Human に始まる有限の鎖です。各段に以下が含まれます。

- `Provenance`：実際の発行直前状態 `pre` が到達可能で、`body.id = pre.serial` と `body.issuedAt = pre.now` が成り立つ。
- そこで `IssueAllowed` が成立し、その発行を経た状態 `issue pre c` から最終状態まで `Steps` で辿れる。
- Policy と、存在する場合の個別承認には、それより先の到達可能な Human 確定状態がある。確定操作は根拠の具体的内容に束縛されている。
- 子の委譲元は親の委譲先 Workload に一致し、親は再委譲を許可し、親の確定番号は厳密に小さい。

都合のよい任意の状態を選んで「その時点では承認が有効だった」とする命題ではありません。発行状態の番号・時刻と後続履歴を明示的に束縛します。

## INV-02：権限の非増幅

| 定理 | 結論 |
| --- | --- |
| `inv02_no_amplification` | 到達可能な状態の任意の記録は、任意の祖先の Permission Set に含まれる |
| `inv02_source_policy` | 当該記録の **`issuedAt` 時点**の Human の範囲、当該 Policy、存在する個別承認の範囲に含まれる |
| `inv02_origin_bound` | 任意の記録の範囲は、起点の発行時の Human の範囲、起点の Policy、存在する起点の個別承認の範囲に含まれる |

`Within` は対象・操作の組ごとの包含です。親超過の要求を切り詰める処理はなく、その内容での発行を拒否します。子発行時も Human の現在範囲を再確認します。

## INV-03：期限の非延長

| 定理 | 結論 |
| --- | --- |
| `inv03_interval` | 各区間は非空で、任意の祖先の始点以上から始まり、その満了以下で終わる |
| `inv03_exact_expiry` | 満了は `expiry` が定める TTL・セッション・Policy・適用承認・親の最小期限と等しい |
| `inv03_ttl_bound` | TTL は正で DA 設定の `maxTtl` 以下、満了は `issuedAt + maxTtl` 以下。発行権限も非空である |

有効区間は `[issuedAt, expiresAt)` です。親や承認の期限ちょうどに新規発行できません。祖先の期限は親の満了を通じて伝播します。`maxTtl` の具体値が適切かは A-08 の運用判断です。

## INV-04：発行確定時の承認

`inv04_approval` の結論は `Provenance` です。発行状態への時刻・番号の束縛、発行遷移と後続履歴、`IssueAllowed`、根拠の有効性、Human 確定操作の先行を一つの命題で読めます。

当該 Policy は発行時に記録に存在し、未撤回で有効期間内であり、主体・委譲先・受領者・方式と外部条件に一致します。個別承認が必要なら、同じ申請 ID と Context に対応し、対象・操作を含む有効な承認が必要です。再委譲許可も Policy と必要な承認に由来し、許可を狭めることはできます。

## INV-05：撤回後の任意の後続履歴

`DependsOn` は、当該発行自身またはいずれかの構造的祖先が使った個別承認であることを表します。`approval_dependencies_complete` はこの述語と再帰的な承認列挙の同値を示します。列挙漏れや余分な依存がないことを、発行判定と独立に述べています。

`inv05_no_issue_after_revocation` は `ancestorApprovals` または `ancestorEvidence` における任意の有限遷移列 `s →* t` を対象にします。`s` で承認が撤回済みなら、`t` の記録のうち `s` に存在しなかった新しい記録は、その承認に `DependsOn` ではありません。既発行分の存在を禁止する命題ではありません。

`policy_dependencies_complete` と `inv05_policy_after_revocation` は Policy について同じ保証を与えます。採用規則の定理 `inv05_ancestor_evidence` は両方をまとめます。`s` から `t` の間に加わった任意の記録について、自身と全祖先が依存する個別承認も Policy も `s` では撤回されていません。

## 不変性と一意性

| 定理 | 結論 |
| --- | --- |
| `records_preserved_steps` | 任意の後続履歴で既発行記録をそのまま保持する。期限も記録の一部である |
| `revocations_preserved_steps` | 撤回は任意の後続履歴で残る |
| `policies_preserved_steps`、`approvals_preserved_steps` | 確定済みの根拠の内容を消去・更新しない |
| `record_ids_distinct`、`policy_ids_distinct`、`approval_ids_distinct` | 到達可能な状態で各種類の ID リストに重複がない |
| `record_rank`、`policy_rank`、`approval_rank` | 保存済みの ID は現在の確定番号より小さい |

## 帰納法と非空虚性

`Certified` は局所条件を蓄積する証明用の補助述語です。それ単体を Human 承認来歴とは呼びません。履歴の帰納法で構成し、包含の推移性によって全祖先の結論を導きます。公開の `Trace` と `Provenance` は別に、実際の到達可能な発行・承認履歴に束縛します。これらの結論を発行条件に戻して使う循環はありません。

`Examples.lean` では、事前承認と個別承認の初回発行、同じ承認からの複数発行、非空権限の三段階の縮小、期限直前、承認撤回と Policy 取り消し、同時刻の両順序を検査します。弱い解釈で成立する履歴を強い解釈が拒否することも対照します。全件拒否するモデルではこれらの正常例が成立しません。
