# 未完成の PCP 鍵へのアクセス制御設定を一度だけ観測する

この試験は配備手順ではありません。Windows 側の本人が承認した一回に限ります。別の担当は実行しません。すでに試行した場合、実行の有無が不明な場合、対象やハッシュが一致しない場合は中止します。再実行を機械的に防ぐ永続状態は作りません。

## 準備

対象コミットの同じディレクトリから次の二つだけを生バイトで取り出します。改行を変換しません。

| ファイル | SHA-256 |
| --- | --- |
| PreFinalizeProbe.cs | 2964d15a471d37c6ab3b561a1503fdf50162b382a06a4df1bfb4bc1836a8f5b3 |
| HyperVHostSetupPolicy.cs | 8d6bf1fb6852b3bf8814523e2bd60fabaa040412226476453a104156d9803466 |

本人が一度だけ UAC で Windows の標準 64 bit コマンドプロンプトを AutoRun 無効（`/d`）で開きます。管理者と SYSTEM だけが書き込めるローカルの新しい空の作業ディレクトリに二つをコピーし、そこで作業します。親パスを含め、一般ユーザーが変更できる場所、リンクや共有は使いません。`TEMP` と `TMP` もこのプロセス内でその保護先に限定し、PATH は Windows の System32 と Windows ディレクトリに限定します。対象ファイルを `certutil -hashfile` の SHA256 で **コピー後に** 依頼元の値と照合します。保護や照合を確認できなければ中止します。

## 本人による一回の操作

1. 保護先で `"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /nostdlib+ /r:mscorlib.dll /r:System.dll /platform:x64 /warnaserror+ /out:Probe.exe HyperVHostSetupPolicy.cs PreFinalizeProbe.cs` を実行します。コンパイル失敗時は停止します。ほかの実行ファイルや設定ファイルは持ち込みません。
2. `.\Probe.exe` を引数なしで起動し、`descriptor-only` と終了値 0 を確認します。これは合成 SD の構築と照合だけで、PCP を開きません。
3. 本人が試験名を照合し、`.\Probe.exe --once Mitomein.Trial.PreSD.633cab66-6aef-4dc6-b7dc-cfea8f51428b` を一度だけ実行します。直後に別の行で `echo %ERRORLEVEL%` を確認します。エラー・中断・画面消失でも再実行しません。

Microsoft Platform Crypto Provider の Security Descr Support が 1 の場合だけ、新規 ECDSA_P256 machine 鍵の作成を一回要求します（0x60、上書きなし）。未完成ハンドルで Security Descr だけを設定・読み戻します（0x47）。owner/group は SYSTEM、protected DACL は MitomeinHyperVHostEvidence の候補 SID 一件に GENERIC_READ のみです。サービスの存在や SID の実運用上の対応は確認しません。昇格管理者でも SYSTEM owner の指定は拒否され得ます。特権の追加・有効化、条件変更、再試行はしません。

## 終了と報告

標準出力の段階名・戻り値、終了値、OS build、対象コミット、ハッシュ一致の有無を返します。秘密、ユーザー情報、SD 本体は不要です。終了値 0 と matched=True は同じ未完成ハンドルでの一致だけを示し、永続化時の保護を保証しません。

成功・失敗とも取得済みハンドルの解放を試みます。プロセス終了後、今回の作業用ファイルと専用空ディレクトリのみを片付け、昇格プロンプトを閉じます。作成開始後や結果不明時は名前・資源の残存を否定できません。解放は削除ではありません。鍵の再オープン・列挙・削除、Finalize、署名、登録、サービス操作、ACL 修復、TPM 初期化は禁止です。残存確認や清掃は別承認まで保留し、衝突・出自不明の対象には触れません。
