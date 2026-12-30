# 試験用サービスの SCM アダプター（合成検査のみ）

[ホストサービスの初回セットアップ条件](../../../../docs/operations/hyperv-peer/index.html#setup-stages) · [サービス本体](../../service-runtime/README.md)

専用アカウントの一回限りの試験で、試験フローの判断を Windows のサービス管理（SCM）の呼び出しに変える部品です。サービスの新規作成、制限、起動、停止、削除と、起動したプロセスの観察だけを受け持ちます。

実機で実行した範囲は[サービス試験の記録](../../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)にあります。この文書は実機操作の許可ではありません。Windows で呼び出すと実際にファイルやサービスを作成するため、本人の承認なしに実行しないでください。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 触れるもの：[SCM アダプターが触れるものと操作の条件](../../../../docs/contracts/hyperv-peer/service-trial.html#scm-adapter)
- 構成の照合：[SCM アダプターが触れるものと操作の条件](../../../../docs/contracts/hyperv-peer/service-trial.html#scm-adapter)
- 起動と削除の条件：[SCM アダプターが触れるものと操作の条件](../../../../docs/contracts/hyperv-peer/service-trial.html#scm-adapter)
- 残る制約：[SCM アダプターに残る制約](../../../../docs/contracts/hyperv-peer/service-trial.html#scm-limits)
- 合成検査：[SCM アダプターの合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#scm-check)
