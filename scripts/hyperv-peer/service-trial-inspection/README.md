# 試験用サービスの構成照合

[ホストサービスの初回セットアップ条件](../../../docs/operations/hyperv-peer/index.html#setup-stages) · [サービスの最小ライフサイクル](../service-runtime/README.md)

専用アカウントの試験で新規作成するサービスについて、SCM が返す構成を読み、固定した条件と比べる部品です。サービスの構成の判定はここだけにあり、[試験フロー](../service-trial/README.md)と[SCM アダプター](../service-trial/scm/README.md)が起動前と清掃前に使います。実行入口はありません。試験フローを通して実機で動いた範囲は[サービス試験の記録](../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)にあります。

この部品は構成を読むだけです。サービスの検索、作成、変更、起動、停止、削除は行いません。照合に成功しても、起動、削除、配備の許可にはなりません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 入力と結果：[構成照合の入力、結果、条件](../../../docs/contracts/hyperv-peer/service-trial.html#inspection)
- 照合する条件：[構成照合の入力、結果、条件](../../../docs/contracts/hyperv-peer/service-trial.html#inspection)
- 照合できないこと：[構成照合で照合できないこと](../../../docs/contracts/hyperv-peer/service-trial.html#inspection-limits)
- 合成検査：[構成照合の合成検査](../../../docs/verification/hyperv-peer/service-trial.html#inspection-check)
