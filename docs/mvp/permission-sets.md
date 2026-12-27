# Permission Set の管理と委譲

[委譲ポリシー](../design/delegation-policy.md) · [GitHub での委譲](github.md) · [CLI での操作](cli-presets.md)

Permission Set は、名前を付けて保存する不変の Permission の集合です。Permission は Provider が定める Resource と Operation の組です。対象も集合の一部であり、操作名だけの Preset に Policy 側で対象を後付けするモデルではありません。

## 集合に含めるもの

Permission Set は 1〜256 個の重複しない Permission を持ちます。Provider、Resource、Operation は Provider 固有の文字列で保持し、GitHub の Operation は github: 接頭辞を含みます。

| Resource の種類 | 意味 |
| --- | --- |
| repository | 特定のリポジトリに対する操作 |
| repositories | 特定の組織に属する現在・将来の全リポジトリに対する操作 |
| organization | 特定の組織自体に対する管理などの操作 |

全リポジトリを対象にすると、今後作成・移管される非公開リポジトリも含まれます。Broker は申請時に対象の所有組織を確認し、Grant とトークンを申請の具体的な対象に限定します。組織自体の権限をリポジトリへ限定できるとは扱いません。

概念上は異なる Provider の Permission を一つの集合に含められますが、MVP が受け付ける Provider は GitHub だけです。集合には Rule、Condition、承認状態を含めません。同じ集合を、条件や Rule が異なる複数の Policy から共有できます。

## 権限と対象の選択

権限一覧は管理 API の permissions から取得し、対象の候補は既存の GitHub Installation API から取得します。権限一覧の取得失敗は委譲一覧の読み出しと独立して扱います。一覧にあることだけで特定の Installation から発行できるとは判定せず、申請時・発行時に App と本人の現在の権限を確認します。

読み取りと書き込みは別の Operation です。書き込みを含む集合だけでは、読み取りとして申請した操作を覆いません。GitHub の書き込みトークン自体が読み取りも可能なこととは区別します。リポジトリ権限を申請する場合は Metadata の読み取りも明示し、Broker は補いません。

developer などのテンプレートは入力を補助するだけです。テンプレート名や将来の内容変更から、保存済み集合の権限が増えることはありません。

## 作成、複製、廃止

名前は前後の空白を除いて 1〜100 文字、説明は 500 文字以下とし、制御文字を認めません。ID は Broker が生成します。作成済み集合の名前、説明、Permission を更新する API はありません。複製は、別名の新しい集合を作成する操作です。

Console からの作成と廃止は本人の明示的な操作で確定します。CLI からは提案だけを作成し、Console で本人が受理するまで状態を変えません。

廃止は取り消せません。期限内かつ未取り消しの Policy が参照している集合は廃止できず、409 で競合を返します。参照中の委譲を止めるには、対象の Policy を取り消します。廃止しても当時の集合と監査記録は残します。

## Policy との関係

Policy は集合を一つだけ参照し、一つの Condition と一つの Rule を持ちます。Permit と ApprovalRequest の選択は Policy の責務です。Workflow 編集や管理操作など、Provider が個別承認を必須とする Permission を含む場合は Permit の Policy を作成できません。

異なる Policy の Permission は具体的な権限ごとに合算されます。同じ権限に Permit と ApprovalRequest が一致した場合は Permit が優先しますが、Provider 必須承認と本人・Installation・セッションの上限は維持します。詳細は [Policy の評価](../design/delegation-policy.md#申請ごとの評価policy-evaluation)を参照してください。
