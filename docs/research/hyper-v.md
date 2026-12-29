# Windows ホストと Linux ゲストの認証に関する調査メモ

[文書一覧](../README.md) · [実行基盤と Workload Identity](../extensions/workload-identity.md) · [登録の設計](../extensions/hyperv-registration.md)

Windows 11 Pro の Hyper-V 上で、Linux ゲストの鍵を使った申請と、Windows が観測した接続元 VM を一つの署名検証に結び付けられた。実機で使ったのは試験用の一時鍵で、製品への登録や GitHub からの認証情報の取得はこの試験に含めていない。

以下は一つの構成での調査記録。製品の仕様や再実行手順ではない。実測には失敗や判定不能の結果も残す。別の環境で異なる結果が出た場合は、条件の違いとともに追記する。端末・利用者・組織の識別子、鍵や指紋、認証データ、生ログは載せない。

## 接続元 VM を何で識別できるか

- **実機**：Linux 側では VMBus と Hyper-V 用の仮想ソケットを利用できた。ゲストに TPM デバイスは見えなかった。Windows ホストの物理 TPM の有無はゲストのデバイス一覧から判断できない。
- **実機**：Linux の `AF_VSOCK` から Windows の `AF_HYPERV` へ接続できた。ゲストのポートを Windows 側のサービス GUID に対応させる。試験では Windows 側に一時的な通信サービス登録が必要だった。[両端の試作](../../scripts/hyperv-peer/README.md)
- **実機**：待ち受けに使った VM ID はゼロだったが、Winsock の `accept` が返した `SOCKADDR_HV.VmId` は具体的な値だった。事前に選んだ VM、接続元、接続後に `Get-VM` で調べた VM の ID が一致し、状態は `Running` だった。
- **実機**：一般権限で未登録のランダムなサービス GUID に対する `bind` と `listen` が成功した。この試験は直後にソケットを閉じたため、ゲストから到達できるかは分からない。実通信の試験とは権限も登録条件も違う。
- **限界**：VM ID の一致はゲスト内の署名プロセスや実 UID を識別しない。正規 VM が別の場所で作った署名を中継しても、ホストに見えるのは正規 VM からの接続である。

## VM の稼働世代と停止・復元の検出

- **実機**：同じホストで一般権限の `Get-VM` と TPM 管理情報の照会は拒否された。ソケットの待ち受けができても、管理情報を読めるとは限らない。
- **実機**：Host Compute Service（HCS）で対象を一台に限定した照会は、一般権限では `HCS_E_ACCESS_DENIED` になった。呼び出し元の PowerShell は正常終了しており、終了値だけでは失敗を見落とす。
- **実機**：昇格した照会では対象と VM 種別が一致したが、`RuntimeId` は VM ID と同じだった。`State` は文字列 `Running` との完全一致を確認できなかった。値の欠落、表記の違い、実際の停止を区別できないため、停止と記録しなかった。
- **仕様**：[HcsOpenComputeSystem](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsopencomputesystem) はアクセス指定に `GENERIC_ALL` を要求する。読み取りだけの検査には使わず、[HcsEnumerateComputeSystems](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsenumeratecomputesystems) の対象指定を使った。結果文書の解放は [LocalFree](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcswaitforoperationresult) を使う。
- **調査**：確認した Hyper-V の WMI クラス定義には、VM Generation ID を直接取得できる項目が見当たらなかった。VM の世代番号、VM ID、VM Generation ID、通常の起動ごとの識別子は別物である。
- **不採用**：ワーカープロセス ID は再利用できる。稼働時間は一時停止中に進まず、状態変更時刻は起動以外でも変わる。どれも単独では起動や復元の前後を一意に区別できない。
- **調査**：ゲストには VM Generation Counter に対応する ACPI デバイスが見えたが、調べた環境ではドライバーが結び付いていなかった。[Linux 6.8 の vmgenid](https://github.com/torvalds/linux/blob/v6.8/drivers/virt/vmgenid.c) は乱数プールの更新に使っており、値をユーザー空間から直接取得するための API は確認できなかった。
- **調査**：Hyper-V Worker のイベント定義には起動、リセット、再開、復元、移行に関して VM ID を含むものがある。定義を確認しただけで、対象 VM での発生や配送順序は検証していない。イベントが届かなかったことは稼働継続の証拠にならない。
- **実機**：未接続ソケットで `HVSOCKET_CONNECTED_SUSPEND` を 1、0 の順に設定した。初期化済みの出力バッファは順に 1、0 になったが、`getsockopt` の返却長はどちらも 0 だった。最初の「ゼロを読めなかった」という判定は値だけでなく長さも検査していた。
- **未確認**：[Windows SDK](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/hvsocket.h) は非ゼロ指定で VM の一時停止を越えて接続を維持すると説明する。返却長が 0 の観測だけで設定の保持や実際の切断を保証できない。VM の停止・復元・移行は試していない。

## WMI の読み取り権限と Hyper-V の管理権限

- **仕様**：WMI の [Enable Account](https://learn.microsoft.com/en-us/windows/win32/wmisdk/access-to-wmi-namespaces) は名前空間内のインスタンスの読み取りを許す。名前空間への接続後に[プロバイダーが独自に認可する](https://learn.microsoft.com/en-us/windows/win32/wmisdk/maintaining-wmi-security)ため、接続に成功しても対象 VM が見えるとは限らない。
- **仕様**：[Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem) の提供元は VMMS で、UAC による制限を受ける場合がある。取得結果が 0 件なら、対象が存在しない場合と呼び出し元から見えない場合を区別できない。どちらも稼働中とは判定しない。
- **実機**：標準の .NET Framework と System.Management で作成した照会部品を、Windows 11 Pro の一般権限の対話プロセスから一度実行した。VM ID を一件に限定した WMI v2 の直接照会は `NotVisible`（最初の行を取得できず）になった。アクセス拒否の例外は発生していない。状態値を検査する前に処理を打ち切ったため、停止とも正常稼働とも判定していない。
- **実機**：別の時点に、本人の承認で一時昇格したプロセスから同じソースで同じ VM を一度照会した。対象と一致する一件を取得し、`EnabledState` が 2、`HealthState` が 5、`OperationalStatus` が 2 の一要素だけという検査に通った。グループや ACL の変更はしていない。二度の観測は同時ではないため、一般権限で 0 件だった原因を権限差だけに絞ることはできない。
- **未確認**：Windows 11 Pro でこのクラスを読むのに必要な最小権限は、調べた公式資料からは特定できなかった。`Get-VM`、HCS、WMI の直接照会は別々に扱う。対話ユーザーでの結果だけでは、専用仮想アカウントの可否も分からない。
- **権限の範囲**：照会条件で VM ID を一件に絞っても、呼び出し主体がほかの VM を読めないことは保証できない。Windows Server の[グループの説明](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)では Hyper-V Administrators は Hyper-V の全機能を利用できる。読み取り専用のグループではない。
- **未採用の案**：管理権限が必要なら、署名鍵にアクセスできない照会専用サービスに管理操作を分離する案がある。ただしそのサービスの侵害で VM を操作される危険は残る。署名側が照会元を認証し、照会結果を今回の接続と対応付ける必要もある。

## TPM 保護鍵、署名形式、サービスの権限

- **実機**：Microsoft Platform Crypto Provider（PCP）で ECDSA P-256 の無名一時鍵を作り、署名と検証に成功した。プロバイダーの一覧表示に失敗した場合も、CNG の API から直接利用できた。
- **相互運用**：P-256 の ECDSA 公開鍵 blob は `ECS1`。似た名前の `ECK1` は ECDH 用だった。72 バイトのうち先頭 8 バイトがヘッダーで、残りは 32 バイトずつの X、Y 座標。Web Crypto には先頭に `0x04` を付けた 65 バイトの非圧縮点を渡した。
- **相互運用**：CNG の署名は 64 バイトの P1363 形式だった。Node.js とローカル workerd の両方で受信したバイト列を検証し、本文の改変を拒否した。署名済みの JSON を再構築してから検証する必要はない。
- **実機**：一時鍵でハードウェア実装、エクスポート不可、署名用途の属性を読み取れた。`PCP_TPM2BNAME` を取得できた一方、`PCP_TPM2B_PUBLIC` は `NTE_NOT_SUPPORTED` だった。ローカルで読める属性だけでは、遠隔の検証者が物理 TPM と vTPM を区別したことにならない。
- **実機**：サービス名から Windows が算出した SID が候補と一致した。その SID に読み取りだけを許可する合成セキュリティ記述子（SD）を作成し、所有者、グループ、保護されたアクセス制御リストを照合できた。名前からの計算には、実サービスの登録や起動は不要だった。
- **実機**：PCP が SD 対応を報告し、昇格したプロセスから未完成の名前付きマシン鍵に候補 SD を指定できた。同じハンドルで読み戻した内容は一致した。所有者とグループは SYSTEM とし、専用サービス SID 一件だけに `GENERIC_READ` を指定した。
- **未確認**：上の試験では鍵を完成させずにハンドルを解放した。初回の永続化と同時に保護が成立するか、再オープン後に SD が維持されるか、未完成の名前や資源が残ったかは不明。ハンドル解放と鍵削除は別操作である。[鍵作成](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey)・[プロパティの指定](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsetproperty)・[ハンドル解放](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfreeobject)
- **未確認**：専用仮想アカウントから PCP を開けるか、読み取り権限だけで属性の取得と署名ができるか、対話ユーザーからの利用を拒否できるかは未測定。一般ユーザーや管理者での成功を専用サービスの成功に読み替えない。[初回セットアップの条件](../../scripts/hyperv-peer/HOST-SETUP.md)

## 鍵を使わない一時サービスの起動と清掃

Windows 11 Pro build 26300 で、専用仮想アカウントのサービスを手動起動し、35 秒間の稼働と正常停止を確認した。試験したのは、サービスの実行主体と特権、鍵を使わずに PCP を開いて実装の種類を確認できることまでである。サービスからの署名や WMI の照会、VM との通信は試していない。

- **実機での拒否**：最初は、PowerShell 5.1 が親ディレクトリの ACL を調べる段階で `InvalidCastException` になった。`AceFlags` に対するビット演算は合成した 4 例すべてで同じ例外になった。ACL の許可条件を変えずに `HasFlag` で判定すると、4 例とも継承専用フラグの有無を区別できた。
- **実機での結果回収**：終了コードの合成検査 49 件を通した後、承認済みの管理プログラムとサービス本体を照合し、本人の UAC 承認後に一度起動した。終了値 `0x53BC1659` はサービスの停止と登録の削除までは成功し、サービス用のファイルを取り除く段階で止まったことを示す。別の非昇格照会でもサービス登録はなく、配置先には試験時のハッシュと一致する実行ファイルだけが残っていた。
- **別工程の清掃**：対象の同一性と保護を再確認し、別の UAC 承認後にそのファイルと空の専用ディレクトリだけを削除した。非昇格の親から両方の不在を確認した。プロファイルは削除していない。[fsutil file](https://learn.microsoft.com/ja-jp/windows-server/administration/windows-commands/fsutil-file) は `queryfileid` の用途を定めているが、出力の末尾が ID であるとは定めていない。日本語の出力を末尾だけで判定すると照合に失敗した。これは別工程の判定で、元の清掃が失敗した理由ではない。

### ファイル削除のどこを切り分けるか

終了値だけでは、配置の再照合、削除権限での再オープン、削除の指定のどこで失敗したかは分からない。[配置部品](../../scripts/hyperv-peer/service-trial/placement/TrialDirectory.cs) と Microsoft の API 仕様を突き合わせると、次の違いがある。

1. [ReOpenFile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile) は元の対象を `CreateFile` で作ることを前提としている。試作は親を `CreateFileW` で開くが、その下の対象は親ハンドルを基準に [NtCreateFile](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile) で作る。この組み合わせの動作を `ReOpenFile` の記載だけでは保証できない。
2. `ReOpenFile` では、新たに求めるアクセス権と既存ハンドルの共有条件、逆に新しい共有条件と既存ハンドルのアクセス権の両方が整合しなければならない。サービスが停止しても、ほかのハンドルの有無や共有条件までは分からない。
3. [SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle) の `FileDispositionInfo` はクラス 4 で、削除を指定するには `DELETE` 権限が必要になる。[FILE_DISPOSITION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_disposition_info) の唯一のメンバーは `BOOL` ではなく [`BOOLEAN`（`BYTE`）](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types) である。試作が渡す 1 バイトはこの定義と一致する。戻り値の `BOOL` と混同して 4 バイトに変える根拠はない。

次の検査では、サービスを起動せず、一般権限で新しく作った試験用のファイルだけを使う。各 API が失敗した直後に[エラー番号](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-getlasterror)を取得し、処理段階とともに記録する。別工程での削除成功を、元のハンドルによる削除の成功とはみなさない。

## Windows のログオンと本人確認

- **実機**：一般権限のプロセスで `.NET` の `WindowsIdentity.Groups` にログオン SID は見えなかった。同じ条件で `GetTokenInformation` の `TokenLogonSid` は一件を返し、`TokenStatistics` の `AuthenticationId` は非ゼロだった。
- **実機**：親と、その親が起動した子のログオン SID と AuthenticationId はそれぞれ一致した。親は子のトークンを照会するだけで比較できた。別ログインや再起動をまたいだ一意性は検証していない。
- **実機**：`WTSSessionInfoEx` で現在のセッション番号との一致、Active 状態、ロック状態フラグが既知であること、ログオン時刻と現在時刻の順序を確認できた。非表示ウィンドウで自分のセッションの変更通知を購読し、すぐに解除できた。ログアウト時の通知配送は未確認。
- **実機**：Windows Hello の利用可否の照会と、デスクトップアプリでの `IUserConsentVerifierInterop` の取得に成功した。本人の操作でアプリのウィンドウに対する確認を一度要求し、非同期処理の完了と `Verified` を確認した。確認に使った方式は特定していない。
- **実機での拒否**：自己トークンの読み取りに一律 1024 バイトを渡すと、`TokenElevation` が `ERROR_BAD_LENGTH` で失敗した。4 バイトにすると成功した。同じ環境で比較したほかの4項目は 1024 バイトでも成功したため、すべての項目が余分な長さを拒むわけではない。
- **実機での再利用**：別の結合試験（`e0dfbb1`）では、一般権限の対話アプリが本人確認を一度だけ要求し、前後で同じログオンを確認した。続けて通常 UV を二度取得しても期限は変わらず、破棄後の取得は拒否された。出力のフィルターが残したのは一致判定だけで、各条件の成立は終了値 0 とその版の成功条件から確認した。
- **限界**：この結果を受け取ったのは対話アプリである。別のサービスや Broker が、どのログオンで誰が何を確認したかを検証できたわけではない。[認証の鮮度と失効条件](../extensions/authentication-freshness.md)

## ゲストの鍵と接続元の照合

- **ローカル**：Linux CLI の ML-DSA-65 署名を Broker で検証できた。登録先、親ホスト、VM、UID、Workload、公開鍵、期限、乱数を登録専用の用途に束縛した。鍵所持だけで VM や本人との対応は確定しない。[ゲスト登録用の鍵所持証明](../extensions/hyperv-guest-registration-pop.md)
- **実機**：ゲストが登録申請の署名対象と署名から用途別のダイジェストを計算し、その値をホスト観測の challenge とした。ホストには鍵や申請本文を送らず、接続元 VM と稼働状態の確認後に一時鍵で署名した。ゲストは別経路で受け取ったホスト鍵の指紋を使い、両署名の対応を検証できた。
- **実機での登録フレームの送受信**：別の試験（`a8ce28a`）では、ゲストが申請本文と署名を一つの接続で送り、送信側だけを閉じた。ホストは要求の終端を検出し、事前に指定した VM と接続元の一致、申請の challenge と有効期間、WMI 上の稼働状態を確認した上で、無名の一時 PCP 鍵で観測に署名した。ゲストは同じ接続で応答を受け取り、別経路で受け取った公開点を使い、ローカルの Broker 照合処理で申請と観測の対応を確認した。
- **限界**：この一回は本人が昇格を承認した試験プロセスで成功した。両端の終了値は 0 で、通信のための一時登録を撤去し、両端の作業先を清掃した。専用サービスの権限、運用鍵の保護、本番へのゲスト登録、反復要求の拒否はこの通信では検証していない。
- **運用上の発見**：PowerShell 内でスクリプトを直接呼んだとき、外側の終了値とホスト処理の結果を区別できなかった。別プロセスに分けた結合試験では両端の終了値を個別に取得できた。保護ディレクトリの清掃に追加の昇格が必要な場合もあった。一時登録の撤去と作業ファイルの削除は別々に確認した。
- **ローカル D1**：同じ鍵の登録を繰り返す検査だけでは、鍵の重複拒否と challenge の単回消費を区別できない。異なる鍵で同じ challenge を並行使用し、一件だけ登録できることと、さらに別の鍵でも再使用を拒否することを確認した。
- **ローカル D1**：登録行を更新・削除できないようにしても、SQLite の `INSERT OR REPLACE` で同一 ID を再利用できる場合があった。置換対象となる一意制約を挿入前にも確認し、解除された ID の復活を拒否した。
- **ローカル D1 と模擬 GitHub**：単一リポジトリの読み取りに限定した許可で、並行再送、結果不明後の再発行、引き渡し前の解除を検査した。利用開始前の許可を撤回できない不具合も再現して修正した。実際に受領者へ渡した GitHub トークンを登録解除だけで無効化できるわけではない。[直接発行の試作](../extensions/hyperv-direct-iat.md)

## 連携を解除した後に同じ本人が戻った場合

GitHub のユーザー ID と連携時刻だけでは、連携が続いていたかどうかを判別できない。ローカル D1 で、解除したのと同じ秒に同じアカウントを連携し直すと、アカウントの行が解除前と同じになった。逆に、連携を解除せずに本人が再確認しただけでも、秒が変われば連携時刻が変わった。

そこで、試作では本人ごとの解除履歴の件数を challenge の発行時に記録し、発行の確定時と引き渡し時にも照合した。同じ秒の再連携でも、確定前なら発行を拒否し、確定後なら引き渡さずに失効を要求できた。件数を使えるのは、解除時に必ず履歴を追加し、過去の行を更新も削除もしないためである。履歴を削除する運用に変える前に、別の方法で連携の継続を識別する必要がある。

一方、共用の GitHub 照会処理は今も照会前後の連携時刻を比較する。照会中の再確認で時刻が変わった場合、その試行は拒否された。発行は未確定で、同じ署名済み申請を期限内にもう一度提示すると受理された。拒否の応答からこの理由だけを見分けることはできない。自動再送の根拠にはしない。

## ゲスト鍵で申請した認証情報を Git に一度だけ渡せるか

2026-12-29 に Linux 上で、CLI Session を作らずにゲスト鍵で申請し、模擬 GitHub の Installation Access Token（IAT）で実際の Git 2.34.1 が取得したコミットを照合した。Broker はローカルの workerd と D1、取得先は試験用 CA の証明書を使ったループバック上の HTTPS サーバーである。ホストの証言と本人確認は合成した。前述の Windows 実機との通信試験とは別であり、実際の GitHub に対する認証は検証していない。

- **棄却した方法**：親プロセスで匿名パイプの読み取り側を継承可能にすると、別スレッドから同時に起動した無関係な子も IAT を読めた。検査では3回ともその子が先に読み、本来の子には何も残らなかった。環境変数から IAT を取り除くだけでは、この問題は解決しない。
- **子だけに渡す方法**：親では記述子を実行時に閉じる設定のままにし、対象の子の標準入力にだけパイプを指定した。子が Git の起動前に別の記述子へ移したため、認証ヘルパーは標準入力で Git の問い合わせを受けながら IAT を読めた。対象のプロトコル、ホスト、ポート、リポジトリが一致したときに一度だけ応答し、同じ問い合わせの二回目は拒否した。
- **失効の遅延**：Git の代役が終了しても、子孫がパイプの書き込み側を持つ間は EOF が届かなかった。残りを読み捨ててから失効する旧版では、子孫を3秒残すと失効が約3秒遅れた。読み捨てをノンブロッキングに変更した版では、子孫を8秒残しても、その終了前に失効要求が一件届いた。これは独立に実施した検査で、下記の31件には含まない。
- **受領と利用の区別**：IAT が届いて期限だけが欠けた場合は、Git を起動せずに失効を要求できた。応答そのものを失った場合は、発行の有無が分からず、受領者から失効も要求できない。

`1054db3` の結合検査31件では、別リポジトリ、リダイレクト、証明書の不一致、認証拒否、失効の成否と結果不明も調べた。引数と環境の検査は、模擬 GitHub が要求を処理した時点で動いていたプロセスに限る。短命なヘルパーを含む常時監視、同一 UID の他プロセスからの隔離、親の強制終了後の失効は保証しない。
