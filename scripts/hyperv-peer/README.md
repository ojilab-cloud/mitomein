# Hyper-V Socket の接続元 VM を確認するローカル試作

[実行環境の認証設計](../../docs/extensions/authentication-freshness.md)に関連する #98 の、Windows 11 Pro ホストと Linux VM の通信相手を確認する試作です。製品の CLI、Broker、認証セッションには接続しません。ホストの物理 TPM、鍵、署名、UV、稼働世代、VM 内のプロセスは検証しません。

## 成功条件と通信範囲

ゲストは親ホストの VSOCK CID 2 に、秘密を含まない固定の合成要求を一回だけ送ります。再試行、IP 通信、外部サービスへの接続、ファイル保存はありません。ホストは一接続で終了し、要求以外の本文やゲスト申告の VM ID を受け付けません。

ホストは Winsock の accept が返す SOCKADDR_HV.VmId を、ホストで選択した ExpectedVmId と比較します。その ID で Get-VM を改めて実行し、Id の一致と State が Running であることを確認してから応答します。ホストの最終 JSON が peer-running-observed で、peerVmId と inventoryVmId が一致し、ゲストも応答を確認した場合だけ、今回の通信と稼働情報の照合に成功したと扱います。

listenVmId のゼロ GUID は全 partition から受信するための待ち受け条件であり、接続元の観測値ではありません。試作は最初の接続だけを accept し、その直後に待ち受けを閉じます。別 VM が先に接続した場合は失敗として終了し、次の接続を待ちません。実証中は管理下の VM だけを動かしてください。

## Microsoft 公式仕様

2026-12-28 に次の公開仕様を確認しました。仕様の記述と、実機での成功は区別します。

- [Hyper-V Sockets](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/make-integration-service): Windows 10 以降のホスト、Linux の VSOCKET/HYPERV_VSOCKETS、AF_HYPERV・SOCK_STREAM・HV_PROTOCOL_RAW、SOCKADDR_HV、VM ID、サービスの登録を規定しています。
- 同仕様の Linux VSOCK template は `00000000-facb-11e6-bd58-64006a7986d3` です。先頭の 32 bit（Data1）を port の整数値に置き換えます。既定 port 50098 は 16 進数 c3b2 なので、サービス GUID は `0000c3b2-facb-11e6-bd58-64006a7986d3` です。ランダム GUID は Linux 用には使いません。
- [Winsock accept](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-accept): addr は通信層が認識した接続元のアドレスです。本試作は返された長さ・family・非ゼロ VmId を検査します。Linux/Windows の対象構成で具体的な VmId が返るかは、実機で確認する項目です。
- サービス登録はホストの HKLM に必要で、管理者操作です。登録は VM との直接通信を許す変更であり、単なる表示名の追加として扱いません。

## 必要環境と権限

| 操作 | 権限・前提 |
| --- | --- |
| Linux の構文・help 検査と一回の送信 | 通常ユーザー。Python 3 と AF_VSOCK/hv_sock が必要。sudo や権限変更で失敗を回避しない |
| C# のコンパイルだけ | ホストの 64 bit Windows PowerShell 5.1 の Add-Type。通常ユーザー。SDK や追加パッケージは不要。実機のコンパイル可否は未検証 |
| Get-VM の読み取りとホストの一時実行 | 既存の Hyper-V 管理権限が必要。既に権限を持つ本人が実行する。今回のためにグループへの追加や ACL の変更はしない |
| サービスキーの手動作成・削除 | 本人による管理者操作。試作専用の未使用 GUID のキー一つに限定する |

PowerShell の実行ポリシー、WDAC、Constrained Language Mode などで拒否された場合は未検証として止めます。ExecutionPolicy Bypass、保護の解除、サービス化、ファイアウォールの変更はしません。

## 本人が Windows で実行する手順

以下の操作をエージェントは実施しません。利用者は先に変更点と復旧手順を確認し、両端のファイルを自分で用意します。コマンドはリポジトリのルートから実行します。Windows の通常の PowerShell と、既存の管理権限を持つ PowerShell を区別してください。

1. 通常の 64 bit Windows PowerShell で `powershell.exe -NoProfile -File .\scripts\hyperv-peer\host.ps1 -CompileOnly` を実行します。compiled-only とサービス GUID が出ればコンパイルだけが成功しています。ソケットや管理 API は呼びません。
2. 既存の Hyper-V 管理権限を持つ本人が `Get-VM | Select-Object Id, State` を実行し、対象 Linux VM の完全な ID と Running を確認します。名前だけでは指定しません。VM の設定変更や再起動は不要です。
3. 管理者としてレジストリエディターを開き、`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices` の下に既定サービス GUID のキーが**存在しない**ことを確認します。存在する場合は変更・削除せず中止します。別 port を使うなら 49152〜65535 から選び、CompileOnly に `-Port` を付けて別の GUID を求め、両端にも同じ port を指定します。
4. その未使用 GUID のキーだけを新規作成し、文字列値 ElementName に `Mitomein peer probe temporary` を設定します。他の値、サブキー、ACL、既存サービスには触れません。作成した完全なパスと、今回新規作成した事実を手元に控えます。自動登録処理は用意していません。
5. 既存の管理権限を持つ本人が `powershell.exe -NoProfile -File .\scripts\hyperv-peer\host.ps1 -ExpectedVmId <ホストで確認した完全なGUID>` を実行します。山括弧部分は実際の ID に置き換えます。listening-not-verified が出てから、次のゲスト送信を一度だけ行います。まだ成功ではありません。
6. Linux VM の通常ユーザーが `python3 scripts/hyperv-peer/guest.py` を実行します。ホストの待ち受け中に手動で開始します。認証情報や VM ID は渡しません。
7. 両端の終了コードと、ホストの最終 JSON を照合します。対象コミット、Windows build、PowerShell/Python/Linux kernel の版、既存の権限で実行したか、peerVmId、Running の観測時刻、成功・失敗段階を記録します。秘密や VM 名は記録不要です。
8. 成否を問わず、次の復旧を行います。失敗時に自動再送や設定追加は行いません。

## 実行期限と復旧

ホストのソケット待機は既定で開始から合計 60 秒、ゲストは接続から応答確認まで合計 15 秒です。`-TimeoutSeconds` と `--timeout` は 1〜120 秒で明示変更できます。ソケットは非ブロッキングで、一回の select に残り時間だけを渡します。Get-VM や Add-Type の処理時間に強制上限はありません。管理 API 自体が停止した場合は別の PowerShell から当該の試作プロセスだけを終了し、未確認として記録してください。

通常終了・捕捉した失敗では finally でソケットを閉じ、プロセスの終了でも OS が回収します。中断時は今回起動した powershell.exe だけを終了します。ホストに常駐処理、タスク、鍵や TPM オブジェクトは作成しません。

登録キーは終了時に自動削除しません。本人が管理者のレジストリエディターで、控えたパスが今回新規作成したキーであり、ElementName が上記の値で、ほかの値・サブキーや利用者による変更がないことを確認して、そのキー一つだけを削除します。既存キーだった場合や所有が不明な場合は削除せず確認します。親の GuestCommunicationServices や他のサービスキーは削除しません。必要なら転送した試作ファイルも本人が削除します。

## 失敗の切り分けと保証の限界

| 結果 | 次に確認すること |
| --- | --- |
| preflight の失敗 | 64 bit PowerShell、Add-Type、既存の管理権限、対象 ID と Running、専用サービス登録。拒否を迂回しない |
| socket・bind・listen の失敗 | Windows の対応とエラー番号、port/GUID の競合。登録済みでも通信成立は未確認 |
| accept-and-request の失敗・期限切れ | ゲスト AF_VSOCK、hv_sock、CID 2、port と GUID の対応、開始順序、実際の peer VM ID。GUID がゼロや取得不能なら不成功 |
| running-query の失敗 | accept の観測値と、現在の Hyper-V 管理情報・権限。ゲストの自己申告では補完しない |
| acknowledgement の失敗 | 時間切れ、ゲスト切断。片側の成功を両端成功としない |

Running は問い合わせ時の観測であり、要求・応答との原子的な一貫性や、その後の稼働継続を保証しません。ホスト管理者、OS、Hyper-V を信頼する前提です。正規 VM による中継、VM 内の別プロセス、コピー・復元による同一性、物理 TPM 保護鍵やホストの健全性は未検証です。この成功を Attestation、ログイン、VM 利用許可、Policy の許可に変換する処理はありません。

## この変更で実行できる検査

Linux では `python3 scripts/hyperv-peer/guest.py --help` と `python3 -m py_compile scripts/hyperv-peer/guest.py` を通信なしで実行できます。後者が作る同ディレクトリ内の __pycache__ は検査後に削除できます。不正な port/timeout も接続前に拒否します。Windows の C# コンパイル、AF_HYPERV、accept の VM ID、Get-VM 照合、実際の権限、両端通信は、この Linux 作業環境では未検証です。Windows の実行結果が得られるまで #98 の実機確認済みとは扱いません。
