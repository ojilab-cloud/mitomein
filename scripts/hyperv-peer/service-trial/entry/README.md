# 一時サービス試験の管理 EXE

`TrialManager.exe` は、[試験の流れ](../README.md)を実環境で一回だけ呼ぶ入口です。本人が UAC で昇格した後に、起動側のプログラムから起動します。自分では昇格を求めません。

起動条件を確かめ、承認済みのサービス本体を読み、`TrialHost.Run` を一回呼び、結果を固定の語だけでコンソールに出力します。同じ結果を終了コードにも載せるので、起動側はコンソールを読まずに回収できます。再試行、別の清掃、プロセスの強制終了、鍵の操作、通信は行いません。

**この EXE を起動すると、起動条件を満たした場合は Windows にファイルとサービスを作成します。** Windows 実機ではサービスの起動・停止と登録の削除に成功し、実行ファイルの清掃で止まりました。

## 正本

この README はディレクトリの局所的な説明だけを持ちます。契約、検証項目、観測記録は次の正本を参照してください。

- ビルド：[管理 EXE のビルド](../../../../docs/development/hyperv-peer/index.html#manager-build)
- 起動側が用意するもの：[管理 EXE の起動条件](../../../../docs/contracts/hyperv-peer/service-trial.html#manager-start-conditions)
- 出力：[管理 EXE の出力](../../../../docs/contracts/hyperv-peer/service-trial.html#manager-output)
- 終了コード：[管理 EXE の終了コード](../../../../docs/contracts/hyperv-peer/service-trial.html#manager-exit-code)
- 中断と出力の失敗：[管理 EXE の中断と出力の失敗](../../../../docs/contracts/hyperv-peer/service-trial.html#manager-interruption)
- 検査：[管理 EXE の合成検査](../../../../docs/verification/hyperv-peer/service-trial.html#manager-check)
- 終了コードを使った Windows 実機試験：[観測記録](../../../../docs/evidence/hyperv-peer/service-trial.md#管理-exe-の-windows-実機試験)
- 残った実行ファイルの清掃：[観測記録](../../../../docs/evidence/hyperv-peer/service-trial.md#残った実行ファイルの清掃)
