# 一時サービス試験の管理 EXE

`TrialManager.exe` は、[試験の流れ](../README.md)を実環境で一回だけ呼ぶ入口です。本人が UAC で昇格した後に、起動側のプログラムから起動します。自分では昇格を求めません。

起動条件を確かめ、承認済みのサービス本体を読み、`TrialHost.Run` を一回呼び、結果を固定の語だけでコンソールに出力します。同じ結果を終了コードにも載せるので、起動側はコンソールを読まずに回収できます。再試行、別の清掃、プロセスの強制終了、鍵の操作、通信は行いません。

**この EXE を起動すると、起動条件を満たした場合は Windows にファイルとサービスを作成します。** Windows ではビルドまで確認し、実行はしていません。

## ビルド

C# 5、x64 の実行ファイルとして、既存の 15 ファイルとこのディレクトリ直下の 4 ファイルを一緒にコンパイルします。15 ファイルの内訳は `tests/check.sh` にあります。ビルドは作業先とは別の保護された場所で行います。

## 起動側が用意するもの

EXE は次の条件をすべて確かめ、一つでも違えば試験を始めません。

| 対象 | 条件 |
| --- | --- |
| 引数 | 承認されたサービス本体の SHA-256 だけ。16 進 64 桁で、大文字と小文字は問わない |
| OS | x64 の Windows で動く x64 プロセス。ARM64 上のエミュレーションは拒否する |
| 権限 | UAC の同意で得た完全なトークンで、Administrators が有効なもの。SYSTEM と、UAC で分割されないトークンは拒否する |
| 作業先 | `C:\Program Files\MitomeinHyperVTrialLaunch` に固定。リンクは不可 |
| 作業先の中身 | `TrialManager.exe` と `TrialPayload.exe` の 2 件だけ。設定ファイル、DLL、ログも置けない |
| 保護 | 作業先と両ファイルの所有者は Administrators か SYSTEM。変更できるのは Administrators、SYSTEM、TrustedInstaller だけ。両ファイルともハードリンクは不可 |
| サービス本体 | 1 バイト以上 1 MiB 以下で、SHA-256 が引数と一致する |
| カレントディレクトリ | 作業先 |
| 環境変数 | `SystemRoot`、`windir`、`SystemDrive`、`PATH`、`TEMP`、`TMP` の 6 件だけ。`PATH` は System32、Windows の順の 2 件、`TEMP` と `TMP` は作業先 |
| 標準出力 | コンソールへ直接つながっていること。ファイルやパイプへの転送は拒否する |

起動側は、両ファイルを読み取り専用かつ読み取りだけの共有で開いたまま、この EXE を起動できます。

次の点は EXE では保証できず、起動側と承認者が担います。

- **EXE 自身の真正性**: 起動前に照合し、起動まで差し替えを防ぐ。
- **環境変数の影響**: CLR は `COR_` や `COMPlus_` で始まる変数を `Main` より先に読む。EXE の確認は誤りの検出であり、防御ではない。
- **SHA-256 の出所**: 承認から渡す。作業先のファイルから計算した値を渡すと、照合の意味がなくなる。
- **外側の監視**: EXE が応答しない場合に備える。

## 出力

ASCII の `項目=値` を一行ずつ出します。パス、アカウント名、SID、例外の文は出しません。

| 項目 | 値 |
| --- | --- |
| `run` | `Starting`。`Run` を呼ぶ直前に出す。呼ばない場合は出ない |
| `result` | `NotRun`、`Reported`、`Unknown` |
| `refused` | `None`、`Argument`、`Platform`、`Elevation`、`Location`、`Environment`、`Payload`、`Output` |
| `stage` | [`TrialReport.cs`](../TrialReport.cs) の `TrialStage` の語。報告がなければ `Unknown` |
| `changeAttempted`、`servicePassed` | `True`、`False`、`Unknown` |
| `exitCode`、`specificExitCode` | `0x` と 16 進 8 桁、`NotRecorded`、`Unknown` |
| `residue.<対象>` | `TrialReport.cs` の `Residue` の語 |
| `action.<対象>` | `TrialReport.cs` の `ManualAction` の語 |
| `manualActionRequired` | `True`、`False` |
| `output` | `Complete`。試験の報告を最後まで書いた場合だけ、末尾に出す |

対象は `Service`、`Directory`、`Process`、`Profile`、`LogonRight` の順で、常に 5 件すべてを出します。報告がない場合は、5 件とも `Unknown` と `Investigate` です。

## 終了コード

結果をコンソールに書き終えた場合だけ、マーカー付きの値を返します。値は常に正の 31 ビット以内です。

| ビット | 内容 |
| --- | --- |
| 31〜24 | マーカー `0x53` |
| 23〜20 | 段階。0 から順に `Artifact`、`Preflight`、`Place`、`Register`、`Restrict`、`Enable`、`Start`、`Observe`、`Stop`、`Recheck`、`RemoveService`、`RemoveFiles`、`Completed`（12）。13 は `NotRun`、14 と 15 は予約 |
| 19 | `changeAttempted` |
| 18 | `servicePassed` |
| 17〜15 | `NotRun` の場合の `refused`。1 から順に `Argument`、`Platform`、`Elevation`、`Location`、`Environment`、`Payload`、`Output`（7）。それ以外の場合は 0 |
| 14〜12 | `LogonRight` の残存 |
| 11〜9 | `Profile` の残存 |
| 8〜6 | `Process` の残存 |
| 5〜3 | `Directory` の残存 |
| 2〜0 | `Service` の残存 |

残存の 3 ビットは、`residue` と `action` の組を表します。0 は `Unknown` と `Investigate`、1 は `None` と `None`、2 は `Present` と `Investigate`、3 は `Present` と `Cleanup` です。4〜7 は予約です。`NotRun` ではビット 19、18 と 14〜0 がすべて 0 で、残存は調べていません。

マーカーのない 40 は不明です。報告を得られない、この形式で表せない、コンソールに書けない、のいずれかを表します。サービスの終了コードはこの値に含まれず、コンソールにだけ出ます。

起動側は、値を次のように分類します。

| 分類 | 値の条件 | `run=Starting` | `output=Complete` |
| --- | --- | --- | --- |
| 0: 合格。対応も不要 | `Completed`、`servicePassed` が 1、残存がすべて 1 | あり | あり |
| 10: 合格。手動の対応が残る | `Completed`、`servicePassed` が 1、残存に 1 以外がある | あり | あり |
| 20: `Run` を呼んでいない | `NotRun` | なし | なし |
| 30: 試験が失敗したか、完了しなかった | 上のどれでもない段階か、`servicePassed` が 0 | あり | あり |
| 40: 不明 | 40 | 不定 | なし |

マーカーのないほかの値、予約値、上の形式に反する値、応答なしは、不明として手動で確認します。正常に終わってもサービス用アカウントのプロファイルが残るので、成功時は `0x53CC1649`、分類 10 の見込みです。

マーカーは、CLR の異常終了などの値と区別するためのものです。値の真正性は示しません。起動側は、自分が起動したプロセスのハンドルから読みます。

## 中断と出力の失敗

- 開始前にコンソールへ書けなければ、試験を始めず、40 で終わります。試験中は何も書かないので、出力の失敗で停止や削除が省略されることはありません。
- 試験を始める直前から、Ctrl+C と Ctrl+Break を無視します。コンソールを閉じる操作、ログオフ、強制終了は防げません。その場合はサービスが残り得ます。
- コンソールで文字を選択している間は、Windows が書き込みを止めることがあります。試験が終わっていても、報告と終了が遅れます。

## 検査

`tests/check.sh` に Mono の展開先を渡すと、製品の全ソースから `TrialManager.exe` を作り、その EXE の入口を合成環境で実行します。一般ユーザーで動かし、ループバックだけのネットワーク名前空間を使います。

確認するのは、起動条件ごとの拒否、ファイル共有、出力の全文、出力の失敗です。終了コードは、すべての実行で出力の内容と照合します。さらに、起動条件の照会、ファイル操作、サービス操作を一回ずつ失敗させ、残ったものを「残存なし」と報告しないことを確かめます。

2026-12-29 に Linux x64 の Mono で 655 回の実行がすべて成功しました。CI と `pnpm run check` には組み込んでいません。Ctrl+C の無視は合成検査でも確かめていません。

Windows 11 Pro build 26300 では、`a68aac8` の入力 18 件の SHA-256 を照合し、一般権限で .NET Framework 付属の x64 版 csc を実行しました。終了コードは 0 で、`TrialManager.exe` の生成を確認しました。生成物は読み込みも実行もせず、入力 18 件、EXE、専用の作業先を削除して不在を確認しました。その後に `ResultCode.cs` を加えて `TrialManager.cs` を変えたので、現在の入力 19 件でのビルドは未確認です。

合成環境の応答は文書に基づく想定です。次の点は Windows での確認が必要です。

- 現在の入力 19 件での標準の csc によるビルド
- 起動側での終了コードの読み取り
- 6 件だけの環境変数での CLR の起動と、プロファイルの場所の取得
- 昇格後のトークンの種類と、所有者と ACL の実際の値
- 起動側がファイルを開いたままでの読み取り
- コンソールの判定と、Ctrl+C の無視
