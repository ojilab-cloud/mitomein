# Windows の WebAuthn API の公開ヘッダー

[実認証器による WebAuthn の一回限りの試験](../contracts/webauthn/uv-trial.html)が、試験用の登録の一覧と削除で前提にする Microsoft の公開ヘッダーの記述である。ヘッダーの記述と、実機での挙動は区別する。実際の Windows の応答は確認していない。

## 公開ヘッダーから確認できた範囲

出典は Microsoft の[公開ヘッダー webauthn.h](https://raw.githubusercontent.com/microsoft/webauthn/master/webauthn.h)である。対象は API version 9 を定義する版で、その SHA-256 は[検査スクリプト](../../scripts/webauthn-uv-trial/tests/check-passkey.sh)が固定する。原文に確認日の記録はない。このヘッダーを使う合成検査の実施日は[観測記録](../evidence/webauthn/uv-trial.md#合成検査)にある。

| 項目 | 根拠と限界 |
| --- | --- |
| 必要な API version | 一覧、解放、削除の三関数は version 4 で追加された |
| 構造体 | 一覧の options は version 1。details は version 4 まで末尾への追加だけなので、読む範囲の配置は変わらない |
| 空の一覧 | `NTE_NOT_FOUND` を返すと書かれている。その数値 0x80090011 はこのヘッダーにはない |
| 分からないこと | 一覧に出る登録の範囲、`bRemovable` と削除に必要な権限の詳しい意味、InPrivate の指定が一覧に与える影響、実際の Windows の応答 |
