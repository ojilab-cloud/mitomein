# 鍵の診断値の受領（合成検査のみ）

[管理 EXE](../entry/README.md) · [起動と監視](../launch/README.md) · [試験鍵の管理部品](../../machine-key-trial/README.md)

管理 EXE の終了コードは、鍵の結果を `FailedMayRemain` などの一語でしか示しません。詳細はコンソールにだけ出るため、呼び出し側のプログラムからは回収できませんでした。管理 EXE は同じ詳細を受領ファイルにも書き、呼び出し側は一般権限の `ReceiptReader.exe` でそれを読みます。

**Windows では一度も動かしていません。** この文書は実行の許可ではありません。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 受領ファイル：[受領ファイルの作成と内容](../../../../docs/contracts/hyperv-peer/service-trial.html#receipt-file)
- 内容：[受領ファイルの作成と内容](../../../../docs/contracts/hyperv-peer/service-trial.html#receipt-file)
- 読み取り：[受領ファイルの読み取り](../../../../docs/contracts/hyperv-peer/service-trial.html#receipt-reader)
- 実行済み試験と未実測の受領ファイルの扱い：[実行済みサービス試験の扱い](../../../../docs/operations/hyperv-peer/index.html#service-trial-launch)
- ビルド：[受領ファイルの読み取り EXE のビルド](../../../../docs/development/hyperv-peer/index.html#receipt-reader-build)
- 検査：[受領ファイルの合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#receipt-check)
- 検査の結果：[観測記録](../../../../docs/evidence/hyperv-peer/service-trial.md#試験鍵を使う版の合成検査と-windows-ビルド)
- 限界：[受領ファイルの限界](../../../../docs/contracts/hyperv-peer/service-trial.html#receipt-limits)
