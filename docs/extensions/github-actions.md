# GitHub Actions のジョブからの権限申請

[今後の拡張](README.md) · [実行基盤と Workload Identity](workload-identity.md) · [Delegation Policy の拡張](delegation-policy.md)

MVP では、[Workflow を変更するための権限](../mvp/permissions.md)を CLI 配下の Workload に委譲します。将来は、GitHub Actions で実行されるジョブも独立した Workload として Mitomein に権限を申請できるようにします。

ジョブの実行時には、開発者のセッションがすでに終了していることもあります。ジョブは自身の身元を証明し、利用するリソースと必要な権限について新しい Grant を取得します。Workflow を変更した人や実行を開始した人の権限、CLI の Grant は引き継ぎません。

## 実行時の委譲

```mermaid
sequenceDiagram
    participant J as Actions ジョブ
    participant I as GitHub OIDC
    participant B as Broker
    participant H as 承認者
    participant C as Credential Provider
    J->>I: Broker 宛ての身元証明を要求
    I-->>J: OIDC トークン
    J->>B: 身元証明と権限申請
    B->>B: 証明を検証し、申請に対して Policy を評価
    opt Require Approval
        B->>H: 実行元と実効権限を提示
        H-->>B: 承認または拒否
    end
    alt 有効な委譲の根拠がある
        B->>B: 申請したジョブに Grant を作成
        B->>C: 許可された範囲で発行を依頼
        C-->>B: 短命な認証情報
        B-->>J: 申請元へ引き渡し
    else 拒否・期限切れ・検証失敗
        B-->>J: 発行せずに結果を通知
    end
```

[GitHub Actions OIDC](https://docs.github.com/en/actions/reference/security/oidc) を使って、[WIF](workload-identity.md) による身元確認を行う方針です。ジョブは id-token の書き込み権限を使って OIDC トークンを取得します。外部サービスに対して何を許すかは、Broker が改めて判断します。

## どのジョブを信頼するか

| 判断 | Broker が確認すること |
| --- | --- |
| 証明を受け入れられるか | 信頼する発行者、署名、Broker を示す宛先、有効期間、証明の再利用の有無 |
| どこから実行されたか | 組織とリポジトリの識別子、イベント、参照先、コミット、必要に応じて Environment |
| どの定義を実行したか | 呼び出し元の Workflow とその版。再利用可能な Workflow を信頼する場合は呼び出し先と承認済みの版 |
| 誰が何を委譲できるか | 検証済みの属性に対応する Delegator、対象リソース、許可する操作、適用する Policy、個別承認を求める相手 |

[再利用可能な Workflow](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-with-reusable-workflows) では、呼び出し先を示す job_workflow_ref と job_workflow_sha を、呼び出し元の情報と区別します。承認済みの定義でも、呼び出し元が変更できるコードや入力が委譲範囲に及ぼす影響を確認します。

## 判断と失効の単位

[共通の Delegation Policy](../design/delegation-policy.md) をジョブの申請ごとに評価します。Permit なら事前承認を適用し、Require Approval なら Policy で特定した承認者に判断を求めます。個別承認が必要なときに承認者を特定できなければ、発行を止めます。Deny、必須の証明の欠落、期限切れの場合も発行しません。

同じ Workflow の再実行で権限を申請するときも、新しい証明と判断が必要です。監査ではリポジトリ、実行 ID、実行の試行番号、申請元ジョブ、適用した不変の Policy と Permission Set、具体的な権限の根拠と本人による作成・確定、評価結果、個別承認を求めた場合の回答、Grant、発行結果を関連付けます。一つの実行に複数のジョブが含まれるため、実行 ID だけで受領者を決めません。

導入前に、証明を提示したジョブと受領者の結び付け方、ジョブの終了・キャンセルを検知して追加発行を止める方法、発行済みの認証情報を失効できる範囲を検証します。

## Mitomein が制御できる範囲

Broker による判断が直接及ぶのは、Broker を経由して取得する権限です。GitHub がジョブに渡す [GITHUB_TOKEN](https://docs.github.com/en/actions/concepts/security/github_token)、[Secrets](https://docs.github.com/en/actions/reference/security/secrets)、Runner 自身の権限、クラウドが GitHub OIDC を直接信頼する経路は別に管理されます。

Mitomein で承認を必須にする権限については、同じ操作がこれらの経路から無条件に許可されていないことを確認します。導入時には、Broker が拒否したジョブに対象の権限が残らないか、後続の実行に未承認のアクセスが残らないかも検証します。
