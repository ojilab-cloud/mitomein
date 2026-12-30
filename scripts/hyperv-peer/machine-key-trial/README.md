# machine 鍵の一回限りの試験部品

[初回セットアップ条件](../../../docs/operations/hyperv-peer/index.html#setup-stages) · [ホスト鍵の登録準備](../../../docs/contracts/hyperv-peer/host-key.html) · [Finalize 前の観測記録](../../../docs/evidence/hyperv-peer/pre-finalize.md)

管理者側で PCP の machine 鍵を一件だけ新規に作り、専用サービスの試験に使わせてから削除する部品です。ライブラリだけで、実行入口はありません。

[Windows 実機では作成を試みる段階に達しました](../../../docs/evidence/hyperv-peer/service-trial.md#試験鍵を使う版の-windows-実機試験)。鍵の作成・署名・削除の成否は不明です。この文書は実行の許可ではありません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 固定する対象：[試験鍵の固定対象](../../../docs/contracts/hyperv-peer/service-trial.html#trial-key-target)
- 流れ：[試験鍵の作成から削除までの流れ](../../../docs/contracts/hyperv-peer/service-trial.html#trial-key-flow)
- 管理者の開き直しとサービスの確認：[試験鍵の作成から削除までの流れ](../../../docs/contracts/hyperv-peer/service-trial.html#trial-key-flow)
- 削除の条件：[試験鍵の削除の条件](../../../docs/contracts/hyperv-peer/service-trial.html#trial-key-deletion)
- 未確認のこと：[試験鍵の管理部品の合成検査](../../../docs/verification/hyperv-peer/service-trial.html#trial-key-check)
- 検査：[試験鍵の管理部品の合成検査](../../../docs/verification/hyperv-peer/service-trial.html#trial-key-check)
