# Windows 常駐ホストサービスの最小ライフサイクル（試作）

[初回セットアップ条件](../../../docs/operations/hyperv-peer/index.html#setup-stages) · [ホスト鍵の登録準備](../../../docs/contracts/hyperv-peer/host-key.html) · [実行基盤の信頼範囲](../../../docs/architecture/workload-identity/index.html#trusted-key-models) · [一回限りの試験フロー](../service-trial/README.md)

固定サービスとして SCM から起動し、自分の実行主体を確認した後、鍵を使わずに Microsoft Platform Crypto Provider（PCP）へ到達できるかを一度だけ調べる試作です。製品の実装言語は決めていません。既存の Windows 側の試作に合わせて C# 5 と .NET Framework を使います。

実機で実行した範囲は[サービス試験の記録](../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)にあります。この文書は実機操作の許可ではありません。Windows で呼び出すと実際にファイルやサービスを作成するため、本人の承認なしに実行しないでください。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 開始から停止まで：[サービスの開始から停止まで](../../../docs/contracts/hyperv-peer/host-service.html#lifecycle)
- 署名の時間制限：[署名の時間制限](../../../docs/contracts/hyperv-peer/host-service.html#signing-window)
- 状態と終了コードの読み方：[状態と終了コードの読み方](../../../docs/contracts/hyperv-peer/host-service.html#exit-codes)
- 実行主体の確認：[実行主体の確認](../../../docs/contracts/hyperv-peer/host-service.html#identity-check)
- 合成検査：[ライフサイクルの合成検査](../../../docs/verification/hyperv-peer/host-service.html#runtime-check)
- Windows 標準コンパイラでの確認：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-runtime-の-windows-コンパイル)
- 未確認の範囲：[ライフサイクルの合成検査](../../../docs/verification/hyperv-peer/host-service.html#runtime-check)
