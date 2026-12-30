# 利用時のホスト証言の署名対象（未接続の部品）

[Hyper-V Socket の試作](../README.md) · [鮮度判定の契約](../../../docs/contracts/authentication-freshness/index.html#host-evidence) · [登録専用の観測](../service-wire/README.md)

[GuestRuntimeBinding.cs](GuestRuntimeBinding.cs) は、VM から利用申請を受信し、送信元の VM とその稼働世代に結び付けた署名対象を作ります。形式は Broker の[ホスト証言の検証器](../../../apps/broker/src/domain/hyperv-host-evidence.ts)に合わせています。ソケット、VM 管理情報、鍵、サービスには接続せず、署名もしません。

**この部品だけでは #188 は完了しません。** VM の稼働世代を取得する実装がないためです。世代が不明なら拒否します。固定値、VM ID、合成値で代用して製品に接続してはいけません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 範囲と未完了の条件：[署名対象を作る範囲と未完了の条件](../../../docs/contracts/hyperv-peer/runtime-binding.html#binding-scope)
- 値の出所：[署名対象の値の出所](../../../docs/contracts/hyperv-peer/runtime-binding.html#value-sources)
- 受信を世代の照会で挟む：[受信を稼働世代の照会で挟む順序](../../../docs/contracts/hyperv-peer/runtime-binding.html#generation-bracketing)
- 型では強制できない前提：[型では強制できない前提](../../../docs/contracts/hyperv-peer/runtime-binding.html#unenforced-assumptions)
- 同じ接続での応答を稼働世代に使えない理由：[同じ接続での応答を稼働世代に使わない理由](../../../docs/architecture/hyperv-peer/index.html#connection-response-not-generation)
- 本文の検査：[本文の検査](../../../docs/contracts/hyperv-peer/runtime-binding.html#body-inspection)
- 呼び出し側と Broker に残る責務：[呼び出し側と Broker に残る責務](../../../docs/contracts/hyperv-peer/runtime-binding.html#binding-non-guarantees)
- ローカル検査：[署名対象の結合検査](../../../docs/verification/hyperv-peer/runtime-binding.html#binding-check)
- 確認結果：[観測記録](../../../docs/evidence/hyperv-peer/runtime-binding.md#service-binding-の合成検査)
- Windows での確認：[観測記録](../../../docs/evidence/hyperv-peer/runtime-binding.md#service-binding-の-windows-での合成入力)
- 稼働世代に使える値の限界：[外部仕様の出典](../../../docs/knowledge/hyper-v.md#vm-の世代を表す識別子)
- 未確認の範囲：[署名対象の結合検査](../../../docs/verification/hyperv-peer/runtime-binding.html#binding-check)
