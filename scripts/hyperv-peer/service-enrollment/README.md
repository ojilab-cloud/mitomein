# 初回ホスト登録専用の署名（未接続の試作）

[登録の契約](../../../docs/contracts/hyperv/index.html#host-registration-api) · [ホスト鍵の登録準備](../../../docs/contracts/hyperv-peer/host-key.html) · [初回セットアップ条件](../../../docs/operations/hyperv-peer/index.html#setup-stages) · [共通の鍵検査と署名](../service-signer/README.md)

本人が Console でホストを登録するときだけ使う署名対象と署名器です。契約の正本は Broker の[登録検証](../../../apps/broker/src/domain/hyperv-registration.ts)と [Console 用 handler](../../../apps/broker/src/http/console-hyperv-hosts.ts)です。サービス本体のビルドには含めず、製品側のどのコードからも生成しません。実行入口、設定の読み込み、鍵の作成もありません。

- [HostRegistrationPayload.cs](HostRegistrationPayload.cs) は、challenge の検査と署名対象の組み立てを行います。
- [HostRegistrationSigner.cs](HostRegistrationSigner.cs) は、challenge の JSON を受け取り、本人が Console に貼り付ける packet の JSON を返します。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 入力と確認：[初回ホスト登録専用の署名の入力と確認](../../../docs/contracts/hyperv-peer/host-service.html#host-registration-signing)
- 保護報告の出所：[保護報告の出所](../../../docs/contracts/hyperv-peer/host-service.html#protection-report-sources)
- ゲスト観測の署名との分離：[ゲスト観測の署名とホスト登録の署名の分離](../../../docs/architecture/hyperv-peer/index.html#signer-separation)
- ローカル検査：[初回ホスト登録の署名の結合検査](../../../docs/verification/hyperv-peer/host-service.html#enrollment-check)
- Windows 標準コンパイラでの結合確認：[観測記録](../../../docs/evidence/hyperv-peer/host-service.md#service-enrollment-の-windows-コンパイル)
- 未確認の範囲：[初回ホスト登録の署名の結合検査](../../../docs/verification/hyperv-peer/host-service.html#enrollment-check)
