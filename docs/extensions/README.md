# 今後の拡張

[全体設計](../README.md) · [MVP](../mvp/README.md)

MVP では、CLI でログインした人と、そのセッションから届く申請に [Delegation Policy](../design/delegation-policy.md) を適用します。今後は、実行基盤が証明した属性から委譲先を選ぶ場合や、実行基盤に再委譲を認める場合にも、意思決定の根拠をたどれるようにします。各拡張の導入順は未定です。

## 目次

| 文書 | 確認できること |
| --- | --- |
| [GitHub Actions のジョブからの権限申請](github-actions.md) | ジョブの身元をどう確認し、Workflow の編集とは独立して実行時の権限を委譲するか |
| [Delegation Policy の拡張](delegation-policy.md) | [DA の設計契約](../design/delegation-authority.md)への案内、外部属性の条件、複数申請の影響、再委譲の未決事項 |
| [DA の発行判定と検証者の内部プロトタイプ](da-issuance-prototype.md) | 本番と分離した発行・祖先撤回、非接続署名検証、提示鍵の所持証明、一回交換と Provider 発行結果照合・保留・失効の合成実証 |
| [Attestation と UV の独立した鮮度判定](authentication-freshness.md) | 承認済みの既定期間・VM 間 UV 再利用・失効方針、現在状態と単一 Policy の Hyper-V 対象照合、都度 UV の一回消費の内部実証、観測ごとに独立した証明と実ホスト接続の境界 |
| [WebAuthn 登録の保存と現在の鍵解決の内部試作](webauthn-registration.md) | 製品未接続の登録・解除、解除後の再登録条件と保持期間、期限判定の時点、利用時の再照合、store の保証外 |
| [Hyper-V の登録情報と現在の鍵解決](hyperv-registration.md) | ホストとゲストの本人確認画面・Cookie API、用途別の短命 challenge と原子的な actor 監査、登録・解除・現在鍵解決と権限付与の分離 |
| [ゲスト登録専用の鍵所持証明](hyperv-guest-registration-pop.md) | 既存ゲスト鍵の ML-DSA-65 署名、現在の親登録鍵による登録専用 VM 観測との照合、本人 Console・公開 API・原子的保存への接続と、未実装の Windows サービスとの境界 |
| [登録 VM への直接 IAT 発行の内部試作](hyperv-direct-iat.md) | 単一登録 ID・単一 repo read の本人確定許可、Console セッションによる確定・撤回と監査、ゲスト署名による challenge 取得と再送防止、申請とホスト証言・UV、D1 の一回発行と解除競合、固定1時間の限定例外、製品移行の前提 |
| [Hyper-V Socket の接続元 VM を確認するローカル試作](../../scripts/hyperv-peer/README.md) | 本人が一時実行する Windows/Linux 両端、通信層の VM ID と Running の照合、手動登録の権限と復旧、署名付き実通信の結果と限界 |
| [Windows ホスト鍵の登録準備](../../scripts/hyperv-peer/HOST-KEY.md) | 試験鍵と分離した machine key の公開鍵・属性観測、service SID の前提、所持証明・TPM 鍵証明・登録の区別 |
| [実行基盤と Workload Identity の連携](workload-identity.md) | Windows ホストの TPM 保護鍵と Linux ユーザーの信頼範囲、Federation、Attestation、WIMSE による身元と要求鍵の束縛 |
| [Workload Authorization Grant（WAG）](wag.md) | Workload ごとの事前登録を省き、外部の OAuth 認可サーバーとどう連携するか |
| [Proxy と Phantom Token](proxy.md) | 隔離環境に外部サービスの認証情報を渡さずに権限を行使する仕組みと、導入時の判断事項 |

## 委譲を証明する Assertion

#60 の [Delegation Authority と委譲証明](../design/delegation-authority.md)では、Human から Workload への委譲と親から子への再委譲を DA が証明する契約を定義します。[内部プロトタイプ](da-issuance-prototype.md)はありますが、製品の発行・交換経路には未導入です。Broker 向けのセッション認証情報や GitHub 固有トークンは、それぞれの用途に固有であり、汎用の委譲証明とは区別します。

## CLI のログインに依存しない事前承認

Software Factory が次々と起動する Workload には、開発者の CLI セッションが存在しない場合があります。そこで、信頼する実行基盤が証明した主体と属性を [Policy の適用条件](delegation-policy.md) に使う構成を検討します。

この場合も、Broker は申請ごとに Policy を評価し、Permit、Require Approval、Deny のいずれかを判定します。実行基盤の証明を受け入れる条件と、誰のどの権限を渡してよいかの判断は区別します。

## この Workload は何を申請できるか

**申請資格（Eligibility）** は、Workload ごとに、申請できるサービス、リソース、権限の上限を定めます。対象外の要求を人に回す前に判定できれば、承認者が本来扱う必要のない申請を減らせます。

**申請の妥当性（Necessity）** は、今回の Intent を達成するために、要求された権限が必要十分かを評価します。申請資格の範囲内にも、今回の目的には過剰な権限や、作業に必要な権限が不足した申請があり得ます。

最初は、目的から説明できる権限と、必要性が不明な権限を、その判断の根拠とともに人に提示する形が候補です。規則や AI による推定を取り入れる場合も、申請者の自己申告、検証した事実、推定結果を区別します。

## 誰がどの条件で判断できるか

外部グループを使った審査、個別申請の代理判断、複数人の審査、高権限の申請に対する再認証は、本人の意思決定を補助する将来の候補です。外部グループを使う場合、属性の出所、更新の遅延、所属変更が保留中の申請や既存 Grant に及ぼす影響を定めます。

1 インスタンスにつき Human は引き続き本人 1 人です。代理や外部の審査を導入する場合も、本人の Policy 作成・確定と具体的な申請への個別承認を区別し、新しい権限を誰に認めるかは Human が決めます。Policy に版や独立した Policy Approval オブジェクトを追加することは前提にしません。

## Workload のどの性質を証明できるか

外部の実行基盤が管理する Workload を識別するには、身元を保証する発行者と、その発行者を信頼する範囲を決めます。さらに、要求を送った主体が特定の鍵を使えることまで必要かを判断します。これらの判断と、外部サービスの権限を与える判断は分けて扱います。

| 課題 | 検討する仕組み |
| --- | --- |
| 別の実行基盤が確認した身元を受け入れる | Workload Identity Federation（WIF） |
| 身元の証明と要求の署名鍵を結び付ける | WIMSE の Workload Identity Token と HTTP 署名 |
| 個々の Workload を OAuth クライアントとして登録せずに権限を取得する | Workload Authorization Grant（WAG） |

課題ごとに必要な仕組みを選べます。MVP の [CLI から始める認証](../design/workload.md)、事前承認の適用、[Delegator 本人による個別承認](../design/human.md)は、いずれにも依存しません。

## 利用回数を何に対して制限するか

MVP では個別承認を経て成立した Grant からの発行を一回に限ります。任意の上限を設定する場合は、どの段階で回数を数えるかを決める必要があります。

| 制限の対象 | 数えるもの | 制御する主体 |
| --- | --- | --- |
| Mitomein API 用トークン | そのトークンで受け付けた対象の要求 | Mitomein |
| Grant | その委譲に基づく Credential の発行 | Broker |
| Credential の受け渡し | 受領者が取得できる回数 | Broker |
| 外部サービスのトークン | 外部サービスが受け付けた API 呼び出し | 外部サービス |

回数を数える場合は、消費が確定する時点、同時要求の扱い、通信失敗時に再試行できる範囲を定めます。取得が一度に限られていても、取得したトークンが何度使えるかは変わりません。GitHub の Installation Access Token には利用回数の設定がありません。

このほか、権限を持つ Human が対象を指定して Grant を取り消したり、セッションや主体ごとに発行を一括停止したりする手段を検討します。発行済み Credential の失効確認は別に扱います。

## 実 Credential をどこまで渡すか

隔離環境に外部サービスの Credential を置きたくない場合は、[Proxy と Phantom Token](proxy.md) を検討します。これは Credential を受け取る主体と通信経路の選択です。利用回数制限の有無とは独立しています。

## 接続先を増やすとき

本人確認には [OIDC の共通要件](../design/human.md) を満たす OP を追加できます。Credential Provider の候補には AWS、Google Cloud、Microsoft Entra、Cloudflare、1Password があります。

接続先ごとに発行主体、対象と権限の粒度、期限、取り消し方法、監査上の操作主体を調べます。申請時に指定できる条件と発行後に保証できる条件を整理し、承認者に説明できる範囲を対応対象とします。
