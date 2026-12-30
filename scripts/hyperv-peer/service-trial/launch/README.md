# サービス試験の起動と監視

[試験フロー](../README.md) · [結合部](../join/README.md) · [初回セットアップ条件](../../../../docs/operations/hyperv-peer/index.html#setup-stages)

承認済みの管理 EXE を、保護した専用ディレクトリから一回だけ起動し、終了を待つスクリプトです。対象は Windows PowerShell 5.1 x64 です。試験サービスとそのファイルには触れず、試験の合否も判定しません。

**Windows ではサービスの起動と停止に成功し、サービス用ファイルの清掃に失敗しました。** この文書は実行の許可ではありません。[run-service-trial.ps1](run-service-trial.ps1) が動くと、管理 EXE を通じて実際にサービスを作成します。実行ポリシーの確認と本人の承認が済むまで実行しないでください。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- Windows 担当への依頼：[サービス試験の Windows 担当への依頼](../../../../docs/operations/hyperv-peer/index.html#service-trial-launch)
- 終了コード：[起動スクリプトの終了コード](../../../../docs/contracts/hyperv-peer/service-trial.html#launch-exit-code)
- 管理 EXE の結果（0x53 と 0x54 の下位24 bit）：[起動スクリプトの終了コード](../../../../docs/contracts/hyperv-peer/service-trial.html#launch-exit-code)
- 起動前の拒否（0x55 の下位24 bit）：[起動スクリプトの終了コード](../../../../docs/contracts/hyperv-peer/service-trial.html#launch-exit-code)
- スクリプトが守ること：[起動スクリプトが守ること](../../../../docs/contracts/hyperv-peer/service-trial.html#launch-guarantees)
- 前提と限界：[起動スクリプトの前提と限界](../../../../docs/contracts/hyperv-peer/service-trial.html#launch-limits)
- 判定の検査：[起動スクリプトの判定の検査](../../../../docs/verification/hyperv-peer/service-trial.html#launch-check)
- 確認の記録：[観測記録](../../../../docs/evidence/hyperv-peer/service-trial.md#起動スクリプトの確認記録)
