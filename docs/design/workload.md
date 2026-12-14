# Workload の認証

[全体設計](../README.md) · [詳細設計](README.md) · [暗号方式と鍵の管理](cryptography.md)

MVP では、Mitomein CLI が起動する Workload を対象にします。Workload の事前登録は不要です。Broker は、認証した委譲者（Delegator）のもとでセッションを開始し、そのセッションに限って有効な Workload Principal を作成します。

## Workload とセッションの関係

Workload Identity は、ある実行主体を継続して識別するための情報です。Broker は信頼できる Identity を Mitomein 内の Workload Principal に対応付けます。Workload Session は、その Principal と要求の署名に使う鍵を一定期間結び付けた認証状態です。

MVP では Principal とセッションの有効期間が一致します。将来、実行基盤が継続して同じ Workload を識別できる場合は、一つの Principal が複数のセッションを持てます。どのセッションから届いた申請かは引き続き個別に記録します。

| 区別するもの | 有効な範囲 |
| --- | --- |
| Workload の識別子 | 身元を保証する発行者の管理範囲。主体が消滅した後も、別の主体に同じ識別子を割り当てない |
| セッション ID | 一回のセッション。別のセッションに移っても引き継がない |
| セッション鍵 | その鍵と結び付いた要求の署名と検証。鍵の交換によって別の主体になったとは判断しない |
| Grant | 承認を受けた対象、権限、受領者と条件。同じ Principal が新しいセッションを開始しても自動的に引き継がない |

外部の Identity を受け入れる場合、発行者とテナントを特定した上で、その範囲で一意かつ不変の識別子を使います。識別子は不透明な値として比較し、文字列の一部から所属や権限を推測しません。表示名の変更や同名の Workload の作成が過去の委譲履歴に影響しないようにします。

## MVP でセッションを開始する

1. Human が CLI からログインを開始します。Broker は [OIDC による本人確認](human.md)の結果から Delegator を特定し、セッションを開始する権限を確かめます。
2. CLI はこのセッション専用の鍵ペアを生成し、公開鍵を Broker に提示します。Broker は、ログインした本人が開始した手続きにこの鍵が紐付くことと、CLI が対応する秘密鍵を使用できることを確認します。
3. Broker は Delegator、一時的な Workload Principal、公開鍵、許可する署名方式、有効期限を一つの Workload Session に紐付けます。CLI はこのセッションのもとで Workload を起動します。

これで Workload は申請できるようになります。セッションの開始だけでは Grant も Credential も発生しません。Workload Session の期限は開始元の CLI の Human Session までとし、元のセッションが終了すれば申請や取得も止めます。

## MVP でセッションを使って申請する

Workload が必要な権限を申請すると、CLI がセッションの秘密鍵で Permission Request に署名します。Broker は署名を検証し、登録したセッションから申請者と Delegator を特定します。Workload は申請先の承認者を変更できません。

Broker は [Delegation Policy](delegation-policy.md) に従い、事前承認を適用するか、本人に個別承認を求めるか、申請を拒否するかを決めます。Grant が成立すると、申請元のセッションから Credential を取得できます。セッション ID はこの対応を引くための識別子です。ID の提示だけで申請や取得を許可しません。同じ Delegator が開始した別のセッションからは、この申請に対する Credential を取得できません。

## セッション中の要求を検証する

CLI は [HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html) を用いて Broker 宛ての要求に署名します。Broker は次の点を検証します。

| 検証対象 | 防ぐこと |
| --- | --- |
| セッションの有効性と登録鍵 | 期限切れセッションの継続利用、別の鍵への差し替え |
| HTTP メソッドと送信先 URI | 署名済みの要求を別の処理に転用すること |
| 本文の [Content-Digest](https://www.rfc-editor.org/rfc/rfc9530.html) とその署名 | 申請内容や取得対象の書き換え |
| 署名時刻と期限 | 古い署名の受け入れ |
| セッションに紐付く一回限りの値（nonce） | 有効期間内に同じ署名を再送すること |

認可判断に影響する値は署名で保護します。署名が有効な間は使用済みの nonce を記録し、同時に届いた要求でも同じ nonce を二度受理しません。正規の送信者が新たな署名で同じ申請を再試行したときの重複防止は、申請・発行処理側で扱います。

## どこまで信頼できるか

Broker が確認できるのは、どの Human がセッションを開始し、そのセッションの鍵で要求が署名されたかです。特定のバイナリが実行されたこと、申告された目的どおりに動くこと、同じ端末の別プロセスから鍵を使えないことには追加の根拠が要ります。

秘密鍵を読み出せないプロセスでも、正規の CLI に署名を指示できれば申請を行える可能性があります。[侵害時の影響範囲](../threat-model/evaluation.md)を調べるときは、認証情報を読み取れる処理と、署名や申請を指示できる処理をともに確認します。

MVP では、端末名やプロセス名などの未検証情報を承認画面で識別できるようにします。端末に紐付く鍵の保護や実行環境の検証は [実行基盤と Workload Identity の連携](../extensions/workload-identity.md) で扱います。

また、署名が保護する区間は CLI と Broker の間です。外部サービスに直接提示する Credential が盗まれたときの効力は [Provider の仕様](credentials.md) に従います。
