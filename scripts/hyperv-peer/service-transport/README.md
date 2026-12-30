# ゲスト登録専用の Hyper-V Socket 受信処理（未接続の試作）

[登録専用観測の payload](../service-wire/README.md) · [Hyper-V Socket の試作](../README.md) · [登録専用 PoP](../../../docs/contracts/hyperv/guest-registration-pop.html)

Issue #98 の Windows ホストサービスのうち、ゲストから登録専用 PoP を1件受け取り、署名済み観測を1件返す部分です。C# 5 と標準 .NET Framework だけを使い、`unsafe` は使いません。実サービス、鍵、VM 管理情報、CLI、Broker には接続していません。

- [HyperVRegistrationSocket.cs](HyperVRegistrationSocket.cs): AF_HYPERV の待ち受け、期限、停止、解放。
- [GuestRegistrationExchange.cs](GuestRegistrationExchange.cs): 1要求の解析、観測の生成、署名器の呼び出し、応答。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- フレーム仕様 v1：[登録フレーム v1](../../../docs/contracts/hyperv-peer/registration-frame.html#frame-v1)
- 境界：[ホスト側の受信処理の境界](../../../docs/contracts/hyperv-peer/registration-frame.html#host-receiver)
- accept の失敗：[accept の失敗と接続の処理](../../../docs/contracts/hyperv-peer/registration-frame.html#accept-failures)
- ローカル検査：[受信処理の合成検査](../../../docs/verification/hyperv-peer/host-service.html#transport-check)
- Windows 標準コンパイラでの確認：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-transport-の-windows-コンパイル)
- 未確認の範囲：[受信処理の合成検査](../../../docs/verification/hyperv-peer/host-service.html#transport-check)
