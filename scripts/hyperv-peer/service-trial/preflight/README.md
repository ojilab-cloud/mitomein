# サービス試験の事前照会（試作）

[初回セットアップ条件](../../../../docs/operations/hyperv-peer/index.html#setup-stages) · [サービス本体](../../service-runtime/README.md)

専用サービスの試験が、変更の前後にホストへ尋ねる三つの質問に答える読み取り専用の部品です。`ITrialHost` の `FindService`、`FindProfile`、`ReadLogonRight` に対応します。C# 5、x64、.NET Framework 標準の API だけを使い、unsafe は使いません。

この部品は読み取り専用で、ホストを変更しません。ただし、[結合部](../join/README.md)の `TrialHost.Run` を Windows で呼ぶと実際にファイルとサービスを作成するため、本人の承認なしに呼び出さないでください。結合部を通して実機で動いた範囲は[サービス試験の記録](../../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)にあります。この文書は実機操作の許可ではありません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 答えの決め方：[事前照会の答えの決め方](../../../../docs/contracts/hyperv-peer/service-trial.html#preflight)
- 合成検査：[事前照会の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#preflight-check)
- 未確認の範囲：[事前照会の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#preflight-check)
