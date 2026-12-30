# 清掃の失敗箇所を切り分けるプローブ（試作）

[試験用の配置先とその清掃](../README.md) · [管理 EXE の実機試験](../../../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)

実機試験の終了値 `0x53BC1659` では、`RemoveFiles` のどの API 呼び出しが失敗したか分かりません。このプローブは、配置部品と共通の [FileObject.cs](../FileObject.cs) で清掃の手順を一度だけ繰り返し、失敗した段階と Win32 エラーを数値で返します。サービス、UAC の昇格、運用鍵は使いません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- Windows での初回実測：[観測記録](../../../../../docs/evidence/hyperv-peer/service-trial.md#清掃プローブの初回実測)
- ディレクトリを開き直さない版の実測：[観測記録](../../../../../docs/evidence/hyperv-peer/service-trial.md#清掃プローブの開き直さない版の実測)
- 初回実測に使った版での失敗候補：[観測記録](../../../../../docs/evidence/hyperv-peer/service-trial.md#初回実測の版での失敗候補)
- 動作：[清掃プローブの動作と出力](../../../../../docs/contracts/hyperv-peer/service-trial.html#removal-probe)
- 出力：[清掃プローブの動作と出力](../../../../../docs/contracts/hyperv-peer/service-trial.html#removal-probe)
- 結果の読み方：[清掃プローブの結果の読み方](../../../../../docs/verification/hyperv-peer/service-trial.html#probe-result-reading)
- ビルドと合成検査：[清掃プローブのビルドと合成検査](../../../../../docs/verification/hyperv-peer/service-trial.html#probe-check)
- 未確認の範囲：[清掃プローブのビルドと合成検査](../../../../../docs/verification/hyperv-peer/service-trial.html#probe-check)
