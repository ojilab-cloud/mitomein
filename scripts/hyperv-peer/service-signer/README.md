# ホスト鍵の検査と登録専用の署名器（未接続の試作）

[ホスト鍵の登録準備](../../../docs/contracts/hyperv-peer/host-key.html) · [初回セットアップ条件](../../../docs/operations/hyperv-peer/index.html#setup-stages) · [サービスの結合](../service-host/README.md) · [観測 payload](../service-wire/README.md) · [初回ホスト登録の署名](../service-enrollment/README.md)

[PlatformHostKey.cs](PlatformHostKey.cs) は、固定名の既存 machine 鍵を開いて検査し、同じハンドルで署名する共通部品です。使う署名器は二つです。[HostObservationSigner.cs](HostObservationSigner.cs) は検証済みのゲスト登録観測だけに、[HostRegistrationSigner.cs](../service-enrollment/HostRegistrationSigner.cs) は初回ホスト登録の challenge だけに署名します。

サービス本体のビルドには含めず、製品側のどのコードからも生成しません。鍵の作成、属性の変更、削除、秘密鍵の取り出しを行う API の宣言もありません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 入力：[ホスト鍵による署名の入力と条件](../../../docs/contracts/hyperv-peer/host-service.html#signing-conditions)
- 署名の条件：[ホスト鍵による署名の入力と条件](../../../docs/contracts/hyperv-peer/host-service.html#signing-conditions)
- 保証しないこと：[署名器が保証しないこと](../../../docs/contracts/hyperv-peer/host-service.html#signing-non-guarantees)
- 合成検査：[署名器の合成検査](../../../docs/verification/hyperv-peer/host-service.html#signer-check)
- Windows 標準コンパイラでの確認：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-signer-の-windows-コンパイル)
- 未確認の範囲：[署名器の合成検査](../../../docs/verification/hyperv-peer/host-service.html#signer-check)
