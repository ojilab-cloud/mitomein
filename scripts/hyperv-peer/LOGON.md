# Windows のログオンと本人確認をどこまで観測できたか

Windows 11 Pro build 26300、一般権限の x64 プロセスで確認した結果です。検査は相互に独立しています。本人確認の一回分の同意は消費済みです。再実行しません。検査結果を製品の認証証拠として受け入れません。

| 観測 | 対象コミット | 結果 |
| --- | --- | --- |
| PowerShell 親子での比較 | 459c6d8 | 終了値 2 で比較に至らず。単一プロセスに絞った d5dfd8e では、セッション番号が非ゼロでも WindowsIdentity.Groups にログオン SID は 0 件だった |
| 自分のトークンの専用 API | 7e1a436 | GetTokenInformation で TokenLogonSid が 1 件、TokenStatistics の AuthenticationId が非ゼロだった |
| [親子の照合](LogonTokenProbe.cs) | 5c0aae5 | 自ら起動した子のトークンを TOKEN_QUERY で参照し、ログオン SID、AuthenticationId とも親と一致した |
| [現在のセッション](CurrentSessionProbe.cs) | f626658 | WTSSessionInfoEx のセッション番号が自分と一致した。Active、ロックフラグが既知、ログオン時刻と現在時刻の順序が妥当だった |
| デスクトップ用の本人確認 API | c7aa78a | 非パッケージのプロセスで IUserConsentVerifierInterop を取得し、解放できた。本人確認の要求はしていない |
| [本人の手動操作による確認](ConsentInteropProbe.cs) | 7c279f6 | 本人の同意後、試験アプリのウィンドウから一回要求した。初期化は S_FALSE、要求は S_OK、非同期処理は Completed、結果は Verified、終了値 0。認証方式は特定していない |

[現在セッションの変更通知](SessionNotificationProbe.cs)は、7e3ec3f で非表示ウィンドウに購読を登録し、直ちに解除しました。両方成功し、終了値は 0 でした。実際のログアウトやイベントの受信は試していません。

各試験後に実施者がプロセスの終了と試験ファイルの清掃を確認しました。本人確認を求めるアプリが受け取るのはローカルな結果です。この結果だけでは、別プロセスが同じ確認を信用できることや、登録ホスト、本人、元の申請への束縛を証明できません。

## ソケットと VM 管理情報の権限の違い

同じ環境の一般権限で、未登録の新規ランダム GUID に対する AF_HYPERV の bind（51f8344）と、別の GUID での [listen と即時 close](HyperVBindProbe.cs)（825b953）が成功しました。接続の受付や送受信はしていません。専用サービスの実行権限も未確認です。

一方、既に vmcompute が稼働中の状態で、HCS の Ids に対象 VM 一つだけを指定した照会（acc91da）は、HcsWaitForOperationResult が `0x8037011B`（HCS_E_ACCESS_DENIED）を返しました。PowerShell の終了値 0 は照会成功を意味しません。VM の状態も RuntimeId の有無も判定できません。稼働確認を省いたり、サービスに管理者権限を付与したりする根拠にはしません。

## 観測の限界

親子間の一致は、再ログインや再起動をまたぐ一意性の証拠ではありません。古いトークンが読めることと対話ログインが継続中であることも異なります。ロック、ログアウト、切断、再起動による変化と、低権限サービスが現在状態を確認する経路は未検証です。通知の未着を利用継続の根拠にしません。
