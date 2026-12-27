# 実行基盤と Workload Identity の連携

[今後の拡張](README.md) · [Workload の認証](../design/workload.md) · [GitHub Actions のジョブ](github-actions.md) · [WAG 連携](wag.md)

MVP では、ログインした人が開始したセッションの中で Workload を識別します。CI や Software Factory が Workload を起動する環境では、実行基盤が確認した主体を Broker が受け入れる方式も候補になります。ここでは、その信頼関係と、要求の送信者を検証する方法を整理します。

## 誰の鍵を信頼するか

| 方式 | あらかじめ信頼するもの | Broker が確認できること |
| --- | --- | --- |
| Workload の公開鍵を事前登録 | 本人が確認した主体と公開鍵の対応 | 対応する秘密鍵を使える主体が要求に署名したこと |
| 実行基盤の発行者を登録 | Workload Identity Provider、対象テナント、発行者の検証鍵 | 信頼する基盤が、ある Workload の身元や属性を証明したこと |

公開鍵の事前登録は、鍵を持つ主体を個別に管理できる環境に適しています。発行者を登録する方式では、生成と破棄を繰り返す Workload ごとに Broker へ公開鍵を登録する手間を省けます。その分、発行者がどのように Workload を識別し、誰に証明を発行するかが信頼の範囲を左右します。

HSM、TPM、vTPM による鍵の保護は、どちらの方式とも組み合わせられます。秘密鍵の取り出しを防げても、署名機能を呼び出せるプロセスが複数あると、署名から個々の実行主体を区別できません。鍵を使用できる主体の制限と実行環境の隔離を別途検討します。

## 継続的な識別と再認証の比較

以下は将来の選択肢の比較であり、採用決定でも現在の CLI の延長機能でもありません。MVP は本人がペアリングを承認した鍵とセッションに限って要求を受け付けます。

| 方式 | 信頼の起点と確認できる範囲 | 本人が決めることと失効の課題 |
| --- | --- | --- |
| 端末鍵の登録 | 本人が確認した端末・公開鍵の対応と、その秘密鍵を使えること。鍵が同じでも特定のプロセスやコードの同一性は保証しない | 登録方法、鍵の使用者、保護方法、交換・復旧時の再確認。紛失時に登録と派生セッションを止める範囲を決める |
| Workload Identity Federation | 信頼する発行者・テナント・検証鍵と、その管理範囲の不変な識別子。実行単位を区別できるかは発行者の保証による | 発行条件、受理する宛先・属性、セッション鍵への束縛を決める。発行者の停止や証明の期限切れを既存セッションへ反映する時点を決める |
| 実行環境の Attestation | 信頼する検証者と測定の根拠により、証明時点の環境やコードが基準に合うこと。測定値の一致だけで同じ主体や継続実行とは判断しない | 許容する測定値・更新元、証明の鮮度、要求鍵との束縛、再検証の間隔を決める。侵害・基準変更後の発行停止条件を決める |

これらは排他的ではありません。端末鍵を TPM で保護し、Attestation で環境を確認した発行者が Federation 用の証明を出す構成も考えられます。ただし、どの方式でも認証が成立しただけで権限は発生しません。本人が委譲範囲と Policy の条件を別に確定します。

再認証で旧セッションの委譲を続ける案は、同一性の根拠に加え、継続を認める期間、侵害後の停止保証、既存 Grant への影響について Human の合意が必要です。表示名、自己申告、過去の監査記録から継続許可を推定しません。方式を選ぶまでは、[現行 CLI](../design/workload.md#セッションの継続再認証失効)の新規セッションと旧委譲の非継承を維持します。

## 実行基盤の証明を受け入れる（WIF）

Workload Identity Federation は、ある信頼領域で発行された証明を別の領域が検証し、自身の規則に従ってアクセスを認める仕組みです。Mitomein に適用する場合、Broker は次の判断を行います。

1. **信頼する発行者を選ぶ。** インスタンスの本人が発行者、必要なテナントの識別条件、検証鍵の取得元を登録します。提示された証明を一つの登録に対応付けられない場合は拒否します。
2. **証明の用途を確かめる。** 署名、有効期間、証明の種類と宛先を方式ごとに検証します。基盤内の別のサービス向けに発行された証明を Broker で受け付けないようにします。
3. **主体を識別する。** 発行者の登録と、その範囲での一意な主体識別子から Workload Principal を特定します。属性はその発行者について定めた規則で解釈します。
4. **申請の可否を判定する。** 確認した主体と属性から、申請可能な対象や Delegator を判断します。

Broker は申請ごとに、事前承認された [Delegation Policy](../design/delegation-policy.md) を評価します。評価結果が Require Approval の場合は、[委譲の成立](../design/delegation.md)にその申請への個別承認も必要です。実行基盤の登録と Policy の承認を同時に行う場合も、身元の保証をどこまで信頼したかと、どの権限の委譲を認めたかは別々に記録します。

[RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) は OAuth のトークン交換を定義し、発行者を信頼する条件は導入側に委ねています。[Google Cloud の WIF](https://docs.cloud.google.com/iam/docs/workload-identity-federation) はこの交換方式を使います。Mitomein では、接続先ごとに必要な交換手順と、Broker が主体を識別する規則を分けて扱います。

基盤側の候補には、CI が発行する OIDC トークンや、[SPIFFE / SPIRE](https://spiffe.io/docs/latest/spiffe-about/overview/) が実行環境の検証を経て発行する証明があります。信頼を設定するときは、どの事実を基盤が確認し、どの値を Workload 自身が指定できるかを調べます。

## 証明を提示した主体と署名者を結び付ける（WIMSE）

Bearer 形式の証明は、コピーを持つ別の主体も提示できます。提示者が任意の公開鍵を追加して署名しても、その鍵と証明に記された Workload の関係までは確認できません。

IETF の WIMSE（Workload Identity in Multi System Environments）では、発行者が Workload の公開鍵を含む Workload Identity Token（WIT）に署名し、提示者が対応する秘密鍵の所持を証明する方式を策定しています。

```mermaid
sequenceDiagram
    participant I as Workload Identity Provider
    participant W as Workload
    participant B as Broker
    I->>W: 身元と公開鍵を結び付けた WIT を発行
    W->>B: WIT と対応する秘密鍵で署名した要求
    B->>B: 登録した発行者の鍵で WIT を検証
    B->>B: WIT 内の公開鍵で要求署名を検証
    B->>B: 署名の期限と再送を確認
```

この検証で確かめられるのは身元と鍵の関係です。権限委譲の根拠は別に記録します。WIT の有効期間と個々の要求署名の有効期間も独立して検証します。

## 採用を判断する条件

- **セッション鍵との関係** — WIT に含まれる鍵をどのセッションで受け付けるかを決めます。別のセッション鍵を使う場合は、その鍵への紐付けをどう証明するかを定めます。
- **相互運用性** — MVP と共通する RFC 9421 のほかに、WIMSE 固有の署名対象やパラメーターの扱いを検証します。Workload Credentials 草案第 03 版は汎用実装に ES256 対応を求めています。MVP の ML-DSA-65 のみで相互運用できるとは仮定しません。
- **失効と再評価** — 発行者の鍵の交換、登録の停止、Workload の終了が、発行済みの証明、セッション、既存の Grant に及ぼす影響を個別に定めます。新規発行の停止だけで既存の証明が無効になるとは限りません。

## 参照仕様

以下の WIMSE 文書は検討時点の Internet-Draft です。採用時には改訂差分を確認します。

- [Workload Identity Practices 第 09 版](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-workload-identity-practices-09) — 実行基盤の証明と信頼領域をまたぐ利用
- [WIMSE Workload Credentials 第 03 版](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-workload-creds-03) — WIT と [RFC 7800](https://www.rfc-editor.org/rfc/rfc7800.html) による公開鍵の紐付け
- [WIMSE HTTP Signatures 第 09 版](https://datatracker.ietf.org/doc/html/draft-ietf-wimse-http-signature-09) — [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) を使った鍵の所持証明
