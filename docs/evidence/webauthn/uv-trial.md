# 実認証器による WebAuthn 試験の記録

[試験の契約](../../contracts/webauthn/uv-trial.html)と[検証項目](../../verification/webauthn/uv-trial.html)に対する実行結果である。合成検査は実 Chrome の仮想認証器と偽の webauthn.dll を使う。実機での結果ではない。

## 合成検査

| 項目 | 内容 |
| --- | --- |
| 実施日 | 2026-12-29 |
| 環境 | Linux x64、Node.js 24.24.0、Chrome 159.0.8154.58、Mono 6.8.0.105 |
| 対象 | [合成検査](../../verification/webauthn/uv-trial.html#synthetic-checks)の二つ。原文は対象コミットを記録していない |

- trial.mjs の検査と TrialPasskey.cs の検査は、どちらも成功した。
- どちらも `pnpm run check` には含めていない。

未確認の範囲：仮想認証器の中断は、Windows Hello の中断の証拠にならない。実際の Windows の応答は確認していない。[公開ヘッダーから分からないこと](../../knowledge/webauthn.md#公開ヘッダーから確認できた範囲)も未確認である。

## 実機での試験

実機ではまだ実行していない。実機での登録は[保留](../../operations/webauthn/index.html#uv-trial-hold)している。
