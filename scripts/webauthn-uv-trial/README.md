# 実認証器による WebAuthn の一回限りの試験

[登録の保存と鍵解決の試作](../../docs/contracts/webauthn/index.html) · [鮮度判定の契約](../../docs/requirements/authentication-freshness/index.html)

実認証器による #187 の試験です。Windows のブラウザーと Windows Hello で試験用の登録を一つだけ作り、その登録で一度だけ本人確認をします。応答は、[仮想認証器の検査](../check-webauthn-uv.mjs)と共通の[検証コード](../lib/webauthn-assertion.mjs)で確かめます。Broker、D1、本番の origin には接続しません。

**実機ではまだ実行していません。** 確認できているのは、Linux での合成検査だけです（[記録](../../docs/evidence/webauthn/uv-trial.md)）。現在は[実機での登録を保留](../../docs/operations/webauthn/index.html#uv-trial-hold)しています。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、手順、検証項目、観測記録は次の正本を参照してください。

- 構成：[部品の分担と固定値](../../docs/contracts/webauthn/uv-trial.html#components)
- discoverable な登録を一件だけ作る：[登録の条件](../../docs/contracts/webauthn/uv-trial.html#discoverable-registration)、[中断と期限](../../docs/contracts/webauthn/uv-trial.html#deadlines)、[実機での登録の保留](../../docs/operations/webauthn/index.html#uv-trial-hold)
- 実施前の条件：[実施前の条件](../../docs/operations/webauthn/index.html#uv-trial-preconditions)
- 手順：[手順](../../docs/operations/webauthn/index.html#uv-trial-run)、[再実行の条件](../../docs/operations/webauthn/index.html#uv-trial-rerun)
- 後片付け：[後片付け](../../docs/operations/webauthn/index.html#uv-trial-cleanup)
- 結果の見方：[結果の項目](../../docs/contracts/webauthn/uv-trial.html#result)、[試験が照合する内容](../../docs/verification/webauthn/uv-trial.html#response-checks)
- 合成検査：[合成検査](../../docs/verification/webauthn/uv-trial.html#synthetic-checks)、[公開ヘッダーから確認できた範囲](../../docs/knowledge/webauthn.md#公開ヘッダーから確認できた範囲)、[実行結果](../../docs/evidence/webauthn/uv-trial.md#合成検査)
- 成功しても分からないこと：[成功しても分からないこと](../../docs/verification/webauthn/uv-trial.html#success-limits)
