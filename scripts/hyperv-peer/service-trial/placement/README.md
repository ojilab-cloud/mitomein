# 試験用の配置先とその清掃（試作）

[初回セットアップ条件](../../../../docs/operations/hyperv-peer/index.html#setup-stages) · [ホストサービス本体](../../service-runtime/README.md)

専用アカウントの試験（#98 ③）で使う ITrialDirectory の実装と、ITrialHost のうち配置先を扱う部分（FindDirectory、ReadParentDescriptor、CreateDirectory）です。入口となるプログラムはなく、ライブラリとしてだけコンパイルします。

Windows の[非昇格プローブ](../../../../docs/evidence/hyperv-peer/service-trial.md#清掃プローブの開き直さない版の実測)では、ディレクトリを開き直さない方式で新しい試験ファイルと配置先の清掃に成功しました。**この方式でのサービスの起動と清掃は未確認です。**

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 守ること：[配置先の作成、照合、清掃](../../../../docs/contracts/hyperv-peer/service-trial.html#placement)
- 保持と共有：[配置部品のハンドルの保持と共有](../../../../docs/architecture/hyperv-peer/index.html#placement-handles)
- 照合と清掃：[配置先の作成、照合、清掃](../../../../docs/contracts/hyperv-peer/service-trial.html#placement)
- 合成検査：[配置部品の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#placement-check)
- 未確認の範囲：[配置部品の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#placement-check)

## 構成

| ファイル | 役割 |
| --- | --- |
| [TrialPlacement.cs](TrialPlacement.cs) | Program Files を開いたまま保持し、親の保護の読み戻し、配置先の有無、新規作成を扱う。作成したディレクトリより後に解放する |
| [TrialDirectory.cs](TrialDirectory.cs) | 作成したディレクトリとファイルの書き込み、照合、清掃 |
| [FileObject.cs](FileObject.cs) | ハンドル一つに対する Windows API の呼び出し |

受理する条件は TrialPolicy が決めます。ここでは、作成時に指定した記述子との完全一致と、PlacementFacts で表せない異常の拒否だけを加えます。
