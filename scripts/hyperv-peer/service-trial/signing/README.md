# 試験鍵による一回だけの署名（合成検査のみ）

[試験フロー](../README.md) · [管理 EXE](../entry/README.md) · [署名部品](../../service-signer/PlatformHostKey.cs)

[試験フロー](../README.md)の中で、専用サービスが試験鍵を独立に開いて一回だけ署名し、管理側がその署名を検証する部分です。管理 EXE だけに[試験鍵を作成・削除する部品](../../machine-key-trial/README.md)を組み込みます。ここでは型と呼び出し方だけに依存します。検査には、[代役](tests/SyntheticKeyTrial.cs)を使うものと、実際の部品を使うものがあります。

[Windows 実機では接続元の照合まで成功しました](../../../../docs/evidence/hyperv-peer/service-trial.md#試験鍵を使う版の-windows-実機試験)。署名の要求まで進んだかは不明です。この文書は実行の許可ではありません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 構成：[試験鍵による署名の部品の配置](../../../../docs/architecture/hyperv-peer/index.html#trial-signing-layout)
- 順序：[試験鍵による一回だけの署名](../../../../docs/contracts/hyperv-peer/service-trial.html#trial-signing)
- パイプ：[試験鍵による一回だけの署名](../../../../docs/contracts/hyperv-peer/service-trial.html#trial-signing)
- 返答の意味：[試験鍵による一回だけの署名](../../../../docs/contracts/hyperv-peer/service-trial.html#trial-signing)
- 合成検査：[試験鍵による署名の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#signing-check)
- 未確認の範囲：[試験鍵による署名の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#signing-check)
