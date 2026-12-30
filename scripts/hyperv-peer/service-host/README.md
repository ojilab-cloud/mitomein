# 登録用ホストサービスの結合（未有効化の試作）

[ライフサイクル](../service-runtime/README.md) · [受信処理](../service-transport/README.md) · [稼働状態の照会](../service-inventory/README.md) · [観測 payload](../service-wire/README.md) · [構成条件](../../../docs/operations/hyperv-peer/index.html#setup-stages)

先行する4部品を、一つのサービスの処理としてつなぐ試作です。[RegistrationWorker.cs](RegistrationWorker.cs) は、サービスのワーカースレッドで次の順に動きます。

1. サービスのライフサイクルが、専用 virtual account のトークンを確認し、RUNNING の受理後に鍵を使わず PCP を確認します。どちらかに失敗すると、待ち受けを始めません。
2. AF_HYPERV で待ち受け、接続を1件ずつ受けます。VM ID は accept が返した値だけを使います。
3. PoP の形式と対象を[本人の許可](../../../docs/requirements/hyperv-peer/index.html#guest-registration-approval)と照合した後、その VM だけを WMI で照会します。例外、0 件、Running 以外は拒否します。
4. 検証済みの観測と、サービスの SigningWindow を署名器に渡します。署名後に停止要求、接続の期限、challenge の期限を確認してから応答します。
5. 停止要求を受けると待ち受けと接続を閉じます。ワーカーの終了後にサービスが STOPPED を報告します。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 有効化できない理由：[登録ワーカーを有効化できない構造](../../../docs/architecture/hyperv-peer/index.html#not-enabled)
- 拒否と停止：[登録ワーカーの拒否と停止](../../../docs/contracts/hyperv-peer/host-service.html#worker-refusal-and-stop)
- 本人の許可と署名の回数：[要件](../../../docs/requirements/hyperv-peer/index.html#guest-registration-approval)
- 合成検査：[登録ワーカーの合成検査](../../../docs/verification/hyperv-peer/host-service.html#worker-check)
- Windows 標準コンパイラでの結合確認：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-host-の-windows-コンパイル)
- 未確認の範囲：[登録ワーカーの合成検査](../../../docs/verification/hyperv-peer/host-service.html#worker-check)
