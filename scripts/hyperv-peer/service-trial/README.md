# 専用サービスの一回限りの試験フロー（合成検査のみ）

[初回セットアップ条件](../../../docs/operations/hyperv-peer/index.html#setup-stages) · [サービス本体](../service-runtime/README.md)

試験用の入口を持つ[サービス本体](signing/README.md)を、登録、制限、起動、一回の署名、停止、削除まで一続きで試すための判断と順序です。試験専用で、[配備を段階ごとに承認する契約](../../../docs/operations/hyperv-peer/index.html#deployment-approvals)は変えません。

[試験鍵を使う版の実機試験](../../../docs/evidence/hyperv-peer/service-trial.md#試験鍵を使う版の-windows-実機試験)ではサービスは正常停止しましたが、鍵の処理に合格せず、登録と配置先が残りました。鍵を使わない旧版で実行した範囲は[サービス試験の記録](../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)にあります。この文書は実機操作の許可ではありません。Windows で呼び出すと実際にファイルやサービスを作成するため、本人の承認なしに実行しないでください。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 順序：[試験フローの順序と失敗時の扱い](../../../docs/contracts/hyperv-peer/service-trial.html#flow-order)
- 承認から渡す値：[承認から渡す値](../../../docs/contracts/hyperv-peer/service-trial.html#approved-values)
- 結果の読み方：[試験結果の読み方](../../../docs/contracts/hyperv-peer/service-trial.html#result-reading)
- 残るもの：[残るものと報告しないもの](../../../docs/contracts/hyperv-peer/service-trial.html#residue-not-reported)
- Windows のアダプターに必要なこと：[試験フローが Windows のアダプターに求めること](../../../docs/architecture/hyperv-peer/index.html#trial-adapter-requirements)
- 合成検査：[試験フローの合成検査](../../../docs/verification/hyperv-peer/service-trial.html#flow-check)
