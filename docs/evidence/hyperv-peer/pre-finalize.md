# 未完成の PCP 鍵へのアクセス制御設定の観測記録

承認された一回は終了した。以下は実施記録と当時の手順であり、追加実行の許可ではない。実施後に禁止する操作は[未完成鍵の観測後の制限](../../operations/hyperv-peer/index.html#pre-finalize-restrictions)に定める。

## 実施結果

| 項目 | 内容 |
| --- | --- |
| 対象 | コミット `45d8b26e038e216e8288e744e371d02ccb6f09ba` |
| 環境 | Windows build 26300。保護先で下記の両ソースの SHA-256 が一致したとの報告を Windows 側の実施者から受けた |
| 回数 | UAC 一回、鍵作成の要求一回 |
| 試験名 | `Mitomein.Trial.PreSD.633cab66-6aef-4dc6-b7dc-cfea8f51428b` |

実際には UAC 一回の PowerShell ラッパー内で x64 csc を使用した。引数なしの検査は `descriptor-only`、終了値 0 だった。

`createAttempted=true` で、`openPCP`、`support`、`create`、`setSD`、`sizeSD`、`readSD`、`freeKey`、`freePCP` はすべて `0x00000000`、`matched=True`、`probeExit=0`、`adminExit=0` だった。

この環境では、PCP が候補 SD の設定を受理し、未完成の同一ハンドルから読み戻した owner、group、DACL が[候補](../../requirements/hyperv-peer/index.html#candidate-key-acl)と一致した。

未確認の範囲：

- 最初の永続化への原子的な適用、永続化後の保持、サービスからの利用可否は確認していない。
- Finalize、再オープン、署名、登録、鍵削除、サービス操作は行っていない。
- 試験ファイルと保護作業先は清掃済みである。未完成鍵や資源の残存は未確認である。

## 試験時の手順

実施済みの手順の履歴である。この試験は配備手順ではなく、Windows 側の本人が承認した一回に限った。別の担当は実行しない。すでに試行した場合、実行の有無が不明な場合、対象やハッシュが一致しない場合は中止する。再実行を機械的に防ぐ永続状態は作らない。

### 準備

対象コミットの同じディレクトリから次の二つだけを生バイトで取り出す。改行を変換しない。

| ファイル | SHA-256 |
| --- | --- |
| [PreFinalizeProbe.cs](../../../scripts/hyperv-peer/PreFinalizeProbe.cs) | 2964d15a471d37c6ab3b561a1503fdf50162b382a06a4df1bfb4bc1836a8f5b3 |
| [HyperVHostSetupPolicy.cs](../../../scripts/hyperv-peer/HyperVHostSetupPolicy.cs) | 8d6bf1fb6852b3bf8814523e2bd60fabaa040412226476453a104156d9803466 |

本人が一度だけ UAC で Windows の標準 64 bit コマンドプロンプトを AutoRun 無効（`/d`）で開く。管理者と SYSTEM だけが書き込めるローカルの新しい空の作業ディレクトリに二つをコピーし、そこで作業する。親パスを含め、一般ユーザーが変更できる場所、リンクや共有は使わない。`TEMP` と `TMP` もこのプロセス内でその保護先に限定し、PATH は Windows の System32 と Windows ディレクトリに限定する。対象ファイルを `certutil -hashfile` の SHA256 でコピー後に依頼元の値と照合する。保護や照合を確認できなければ中止する。

### 本人による一回の操作

1. 保護先で `"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /nostdlib+ /r:mscorlib.dll /r:System.dll /platform:x64 /warnaserror+ /out:Probe.exe HyperVHostSetupPolicy.cs PreFinalizeProbe.cs` を実行する。コンパイル失敗時は停止する。ほかの実行ファイルや設定ファイルは持ち込まない。
2. `.\Probe.exe` を引数なしで起動し、`descriptor-only` と終了値 0 を確認する。これは合成 SD の構築と照合だけで、PCP を開かない。
3. 本人が試験名を照合し、`.\Probe.exe --once Mitomein.Trial.PreSD.633cab66-6aef-4dc6-b7dc-cfea8f51428b` を一度だけ実行する。直後に別の行で `echo %ERRORLEVEL%` を確認する。エラー、中断、画面消失でも再実行しない。

Microsoft Platform Crypto Provider の Security Descr Support が 1 の場合だけ、新規 ECDSA_P256 machine 鍵の作成を一回要求する（0x60、上書きなし）。未完成ハンドルで Security Descr だけを設定し、読み戻す（0x47）。owner と group は SYSTEM、protected DACL は MitomeinHyperVHostEvidence の候補 SID 一件に GENERIC_READ のみである。サービスの存在や SID の実運用上の対応は確認しない。昇格管理者でも SYSTEM owner の指定は拒否され得る。特権の追加や有効化、条件変更、再試行はしない。

### 終了と報告

標準出力の段階名と戻り値、終了値、OS build、対象コミット、ハッシュ一致の有無を返す。秘密、ユーザー情報、SD 本体は不要である。終了値 0 と matched=True は同じ未完成ハンドルでの一致だけを示し、永続化時の保護を保証しない。

成功でも失敗でも取得済みハンドルの解放を試みる。プロセス終了後、今回の作業用ファイルと専用空ディレクトリのみを片付け、昇格プロンプトを閉じる。作成開始後や結果不明時は名前や資源の残存を否定できない。解放は削除ではない。
