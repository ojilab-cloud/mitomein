# 一回限りの登録フレーム実機試験（ゲスト側）

[ゲスト側フレームの送受信](../guest-frame/README.md) · [ホスト側のフレーム](../service-transport/README.md) · [登録専用観測の payload](../service-wire/README.md)

[guest-trial.mjs](guest-trial.mjs) は、#98 の登録用フレームを実際の Hyper-V ソケットで一度だけ確かめるための、ゲスト側の試験プログラムです。登録はせず、製品からも呼び出しません。以前の port 50098 と 50099 の試験とは、値もコードも共用しません。

実通信を伴う `--send-once` は一回実施済みで、再接続しません（[記録](../../../docs/evidence/hyperv-peer/frame-trial.md#実機での一回の照合)）。このプログラムは Linux ゲストで動き、Windows のファイルやサービスを変更しません。この文書は実通信の許可ではありません。実行できるのは、承認を受けた Windows 担当だけです。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- 流れ：[登録フレーム実機試験のゲスト側入出力](../../../docs/contracts/hyperv-peer/index.html#frame-trial-guest)
- 引数と入力：[登録フレーム実機試験のゲスト側入出力](../../../docs/contracts/hyperv-peer/index.html#frame-trial-guest)
- 結果：[登録フレーム実機試験のゲスト側入出力](../../../docs/contracts/hyperv-peer/index.html#frame-trial-guest)
- 一時鍵と清掃：[登録フレーム試験の一時鍵と清掃](../../../docs/operations/hyperv-peer/index.html#frame-trial-cleanup)
- 実行前の条件：[登録フレーム実機試験の実行前の条件](../../../docs/development/hyperv-peer/index.html#frame-trial-preparation)
- 確認結果と未確認の範囲：[登録フレーム実機試験で検査してはいけない条件](../../../docs/verification/hyperv-peer/index.html#frame-trial-checks)
- 実機での一回の照合：[観測記録](../../../docs/evidence/hyperv-peer/frame-trial.md#実機での一回の照合)
