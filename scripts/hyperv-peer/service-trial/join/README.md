# 試験フローと Windows 用部品の結合（合成検査のみ）

[試験フロー](../README.md) · [事前照会](../preflight/README.md) · [配置](../placement/README.md) · [SCM アダプター](../scm/README.md) · [初回セットアップ条件](../../../../docs/operations/hyperv-peer/index.html#setup-stages)

三つの部品と[署名の部品](../signing/README.md)をつなぎ、[ITrialHost](../ITrialHost.cs) の全メンバーをそろえる試験専用のライブラリです。[管理 EXE](../entry/README.md) がこのライブラリを呼び出します。[配備を段階ごとに承認する契約](../../../../docs/operations/hyperv-peer/index.html#deployment-approvals)は変えません。

実機で実行した範囲は、鍵を使わない旧版が[サービス試験の記録](../../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)、試験鍵を使う版が[その実機試験の記録](../../../../docs/evidence/hyperv-peer/service-trial.md#試験鍵を使う版の-windows-実機試験)にあります。この文書は実機操作の許可ではありません。Windows で呼び出すと実際にファイルやサービスを作成するため、本人の承認なしに実行しないでください。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 受け持つこと：[試験フローと Windows 用部品の結合](../../../../docs/architecture/hyperv-peer/index.html#trial-join)
- 合成検査：[結合部の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#join-check)
- 未確認の範囲：[結合部の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#join-check)
