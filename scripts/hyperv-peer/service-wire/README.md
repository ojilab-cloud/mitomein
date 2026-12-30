# ゲスト登録専用のホスト観測 payload（未接続の試作）

[Hyper-V Socket の試作](../README.md) · [登録専用 PoP](../../../docs/contracts/hyperv/guest-registration-pop.html) · [ホストサービスの構成条件](../../../docs/operations/hyperv-peer/index.html#setup-stages)

Issue #98 の Windows ホストサービスのうち、登録専用観測の署名対象を作る部分だけの試作です。契約の正本は #148 が登録専用 PoP の文書に追加する「登録専用ホスト観測との非接続照合」です。この変更の基点に #148 は含まれないため、レビュー対象のコミット `57cd17e` を参照しました。

[GuestRegistrationObservation.cs](GuestRegistrationObservation.cs) は C# 5 と標準 .NET Framework だけを使います。ソケット、VM 管理情報、鍵、サービスには触れません。サービス、CLI、Broker、本人登録には接続していません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 信頼する入力と照合：[登録専用観測 payload の入力と照合](../../../docs/contracts/hyperv-peer/registration-frame.html#observation-payload)
- 署名との境界：[観測 payload と署名の境界](../../../docs/contracts/hyperv-peer/registration-frame.html#observation-signing-boundary)
- ローカル検査：[観測 payload の結合検査](../../../docs/verification/hyperv-peer/host-service.html#wire-check)
- 確認結果：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-wire-の合成検査)
- Windows 標準コンパイラでの確認：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-wire-の-windows-コンパイル)
- 未確認の範囲：[観測 payload の結合検査](../../../docs/verification/hyperv-peer/host-service.html#wire-check)
