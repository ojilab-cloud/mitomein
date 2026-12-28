# Delegation Policy と委譲証明の拡張

[今後の拡張](README.md) · [Delegation Policy](../design/delegation-policy.md) · [実行基盤と Workload Identity の連携](workload-identity.md)

MVP では、本人が Console で確定した不変の Policy を、本人の全 CLI セッションまたは特定の Workload Session ID に適用します。複数 Policy の具体的な権限を合算する評価は MVP の範囲です。外部属性による条件、署名付きの委譲証明、再委譲は含みません。

## 委譲の証明（Delegation Assertion）

#60 の Delegation Assertion は、Human が何を Workload に委譲したかを、別の検証者に証明する将来の構想です。権限を使うための Provider 固有トークンや、Workload の身元を示す証明と区別します。

| 対象 | 証明・保証すること | MVP の扱い |
| --- | --- | --- |
| Workload の認証 | どのセッションと鍵が要求を送ったか | CLI と Broker の署名付き要求で確認する |
| Broker 向けの認証情報 | Broker の特定の API へ要求できること | 現在のセッション認証を維持し、汎用の委譲証明とは扱わない |
| Provider 固有の Credential | GitHub などが許す対象と操作 | 現在の GitHub トークンを使う。効力は Provider の仕様に従う |
| Delegation Assertion | Human から Workload への委譲関係と範囲 | 発行・検証・受け渡しを実装しない |

Assertion の形式、発行者と検証者、audience、所持証明、期限、失効確認、再提示の扱いは未確定です。Grant や監査の JSON をそのまま署名して証明とみなすこともありません。導入には Human が信頼の起点と保証範囲を決める必要があります。

将来 Assertion を採用しても、Policy の和集合、本人の現在の権限と利用先の上限、Provider 必須承認、具体的な申請への個別承認を維持します。証明の検証成功だけで、未委譲の権限や新しい受領者を追加できません。

[DA の内部プロトタイプ](da-issuance-prototype.md)で、同一承認からの複数発行と祖先の根拠撤回、非接続の署名検証、提示鍵の所持証明と一回交換を独立して検証しています。MVP の経路、製品の鍵管理・信頼設定、実 Provider の発行には接続していません。

## 実行基盤の属性を条件に使う

Software Factory では、本人がログインしていない間にも Workload が生まれます。将来は、信頼する実行基盤が証明した発行者、テナント、実行条件から、委譲先の集合を選べるようにします。個々の Workload ID が分からなくても、Human は信頼する範囲と Permission Set を指定できます。

[WIF](workload-identity.md) の属性対応付けを参考にしますが、身元の確認と権限の委譲は別の判断です。発行者を登録しただけで委譲は成立しません。署名された属性でも Workload が自由に指定できる値は事実とみなさず、出所と意味を確認します。自己申告の Intent から権限を増やしません。

条件を拡張するときも、どの Human のどの不変な Policy を適用したかを記録します。信頼する属性や発行者を変更して委譲先が広がる場合は、新たな本人の決定を必要とします。証明や登録の期限と取り消しも発行停止条件へ反映します。

## 複数の申請にまたがる影響

[同じ実行環境で異なる権限を使える場合](../threat-model/evaluation.md)、一件の申請に表れないデータ移動や下流への影響が生じます。MVP では本人が Policy の和集合を確認して委譲範囲を決めます。将来の自動評価には、同じ作業の範囲、データを共有できる主体、その関係の保証元を定める必要があります。

取得済みデータは Grant の終了後も残り得ます。発行履歴からデータの消去や移動を推定しません。制限を導入する場合も、[現在の認可状態に対する決定](../design/delegation-policy.md#認可判断と監査記録)と過去の監査を区別します。

## 実行基盤による再委譲

実行基盤に再委譲を認める場合は、親 Grant にその可否と範囲を明示し、各 Workload の子 Grant と基盤の判断を関連付けます。Policy の登録や Assertion の所持だけでは再委譲を認めません。

子 Grant の対象、操作、期間は親が認めた範囲内に収め、制約を緩めません。親の失効時は配下の新規発行も止めます。再委譲の深さ、許可範囲、失効保証は Human が決めます。

## 参照できる仕様

| 参照先 | 検討する内容 |
| --- | --- |
| [Google Cloud WIF](https://docs.cloud.google.com/iam/docs/workload-identity-federation) | 外部属性の対応付けと、主体の集合に対する権限付与の分離 |
| [NIST SP 800-162](https://csrc.nist.gov/pubs/sp/800/162/upd2/final) | 主体、対象、操作、環境条件の属性評価 |
| [RFC 9396](https://www.rfc-editor.org/rfc/rfc9396.html) | 申請対象と操作の構造化 |
| [OpenID AuthZEN](https://openid.net/specs/authorization-api-1_0.html) | 外部認可サービスとの境界 |

これらの仕様や汎用的な Policy 言語、外部認可サービスの採否は未定です。MVP に Assertion や外部属性評価を先行実装しません。
