# Windows のログオン、本人確認、管理情報の観測記録

Windows 11 Pro build 26300、一般権限の x64 プロセスで確認した結果である。検査は相互に独立している。本人確認の一回分の同意は消費済みで、[再実行しない](../../operations/hyperv-peer/index.html#concluded-trials)。検査結果を製品の認証証拠として受け入れない。

## ログオンと本人確認の観測

| 観測 | 対象コミット | 結果 |
| --- | --- | --- |
| PowerShell 親子での比較 | 459c6d8 | 終了値 2 で比較に至らず。単一プロセスに絞った d5dfd8e では、セッション番号が非ゼロでも WindowsIdentity.Groups にログオン SID は 0 件だった |
| 自分のトークンの専用 API | 7e1a436 | GetTokenInformation で TokenLogonSid が 1 件、TokenStatistics の AuthenticationId が非ゼロだった |
| [親子の照合](../../../scripts/hyperv-peer/LogonTokenProbe.cs) | 5c0aae5 | 自ら起動した子のトークンを TOKEN_QUERY で参照し、ログオン SID、AuthenticationId とも親と一致した |
| [現在のセッション](../../../scripts/hyperv-peer/CurrentSessionProbe.cs) | f626658 | WTSSessionInfoEx のセッション番号が自分と一致した。Active、ロックフラグが既知、ログオン時刻と現在時刻の順序が妥当だった |
| デスクトップ用の本人確認 API | c7aa78a | 非パッケージのプロセスで IUserConsentVerifierInterop を取得し、解放できた。本人確認の要求はしていない |
| [本人の手動操作による確認](../../../scripts/hyperv-peer/ConsentInteropProbe.cs) | 7c279f6 | 本人の同意後、試験アプリのウィンドウから一回要求した。初期化は S_FALSE、要求は S_OK、非同期処理は Completed、結果は Verified、終了値 0。認証方式は特定していない |

[現在セッションの変更通知](../../../scripts/hyperv-peer/SessionNotificationProbe.cs)は、7e3ec3f で非表示ウィンドウに購読を登録し、直ちに解除した。両方成功し、終了値は 0 だった。実際のログアウトやイベントの受信は試していない。

各試験後に実施者がプロセスの終了と試験ファイルの清掃を確認した。本人確認を求めるアプリが受け取るのはローカルな結果である。この結果だけでは、別プロセスが同じ確認を信用できることや、登録ホスト、本人、元の申請への束縛を証明できない。

## ソケットと VM 管理情報の権限の違い

同じ環境の一般権限で、未登録の新規ランダム GUID に対する AF_HYPERV の bind（51f8344）と、別の GUID での listen と即時 close（825b953）が成功した。接続の受付や送受信はしていない。専用サービスの実行権限も未確認である。

既に vmcompute が稼働中の状態で、HCS の Ids に対象 VM 一つだけを指定した照会（acc91da）は、HcsWaitForOperationResult が `0x8037011B`（HCS_E_ACCESS_DENIED）を返した。PowerShell の終了値 0 は照会成功を意味しない。VM の状態も RuntimeId の有無も判定できない。この結果を、稼働確認を省く根拠にも、サービスに管理者権限を付与する根拠にもしない。

本人の個別同意後、昇格した一回の照会（5974882）では、対象の ID と VM 種別が一致し、RuntimeId は VM ID と同じだった。今回は稼働世代の区別には使えない。`running=False` は State が文字列 `Running` と完全一致しなかったことだけを示し、未設定や表記差と停止を区別できない。終了値は 1 だった。作業先は清掃済みで、再実行しない。

## 一時停止と Hyper-V Socket の接続

Windows SDK の hvsocket.h は、HVSOCKET_CONNECTED_SUSPEND に非ゼロを指定すると VM の一時停止を越えて接続を維持すると説明する。今回の観測は一般権限で新規作成した未接続ソケットだけを対象とした。VM に接続せず、VM 自体も停止していない。

| 試験 | getsockopt の返却長 | 4 バイトの出力バッファ |
| --- | --- | --- |
| f6a1f44、設定前と 0 指定後 | ともに 0 | ともに 0 |
| [5eebc72、1 指定後と 0 指定後](../../../scripts/hyperv-peer/HyperVPauseProbe.cs) | ともに 0 | 順に 1、0 |

いずれも毎回バッファを 0xA5 で埋めてから読んだ。最初の a02b49a の `readZero=False` は、値が非ゼロであることを示す結果ではない。長さ 4 という検査条件も満たす必要があったためである。対照試験では出力バッファが指定値に応じて変わったが、返却長が 0 なので、有効な ULONG を取得できたとは扱わない。ソケットの close と Winsock の終了は成功した。実際の切断動作、復元の検出、稼働世代の連続性は未確認である。

## 観測の限界

- 親子間の一致は、再ログインや再起動をまたぐ一意性の証拠ではない。
- 古いトークンが読めることと、対話ログインが継続中であることは異なる。
- ロック、ログアウト、切断、再起動による変化と、低権限サービスが現在状態を確認する経路は未検証である。
- 通知の未着を利用継続の根拠にしない。
