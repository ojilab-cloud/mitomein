# 接続元 VM の稼働状態の照会（試作）

[接続元の試験](../README.md) · [初回セットアップ条件](../../../docs/operations/hyperv-peer/index.html#setup-stages) · [管理情報の権限に関する実測](../../../docs/evidence/hyperv-peer/logon.md#ソケットと-vm-管理情報の権限の違い)

Hyper-V Socket の accept で得た VM ID を一つだけ受け取り、その VM がホストの管理情報で正常に稼働中かを調べる、読み取り専用の部品です。C# 5 と .NET Framework 標準の System.Management を使います。サービス、ソケット、署名には接続していません。Windows 実機では一般権限と一時昇格した対話プロセスで比較しました。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 照会と受理の条件：[稼働状態の照会と受理条件](../../../docs/contracts/hyperv-peer/host-service.html#running-vm-inventory)
- 拒否：[稼働状態の照会と受理条件](../../../docs/contracts/hyperv-peer/host-service.html#running-vm-inventory)
- 登録用観測への接続：[稼働照会と登録用観測の接続](../../../docs/architecture/hyperv-peer/index.html#inventory-integration)
- サービスの権限との未解決の関係：[要件](../../../docs/requirements/hyperv-peer/index.html#inventory-privilege)
- 合成検査：[稼働照会の合成検査](../../../docs/verification/hyperv-peer/host-service.html#inventory-check)
- Windows での直接照会：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-inventory-の-windows-直接照会)
- 未確認の範囲：[稼働照会の合成検査](../../../docs/verification/hyperv-peer/host-service.html#inventory-check)
