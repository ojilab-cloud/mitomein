# Hyper-V Socket の接続元 VM を確認するローカル試作

[実行環境の認証設計](../../docs/extensions/authentication-freshness.md)に関連する #98 の、Windows 11 Pro ホストと Linux VM の通信相手を確認する試作です。製品の CLI、Broker、認証セッションには接続しません。既定モードはホストの鍵や署名を扱いません。[任意選択の署名観測](#試験用の署名観測)では使い捨て鍵を一時固定して #130 の検証器に接続します。どちらも物理 TPM による保護の第三者確認、UV、稼働世代、VM 内のプロセスは検証しません。

利用時の要求と VM を結び付ける署名対象は、[未接続の部品](service-binding/README.md)として分けています。稼働世代の取得手段がないため、この部品も実際の証言には使えません。

運用鍵の公開鍵と属性を読む準備は、試験から分離した[Windows ホスト鍵の登録準備](HOST-KEY.md)にまとめています。固定サービス主体、実鍵不要の候補 ACL 検査、配備・生成前の承認条件は[初回セットアップ条件](HOST-SETUP.md)を参照してください。試験用クラスは運用鍵を開かず、登録準備用 inspector も署名しません。

## 成功条件と通信範囲

ゲストは親ホストの VSOCK CID 2 に、秘密を含まない固定の合成要求を一回だけ送ります。再試行、IP 通信、外部サービスへの接続、ファイル保存はありません。ホストは一接続で終了し、各モードで定めた要求以外の本文やゲスト申告の VM ID を受け付けません。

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
| C# のコンパイルだけ | ホストの 64 bit Windows PowerShell 5.1 の Add-Type。通常ユーザー。SDK や追加パッケージは不要。Windows 11 Pro でコンパイル確認済み |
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

通常終了・捕捉した失敗では finally でソケットを閉じ、プロセスの終了でも OS が回収します。中断時は今回起動した powershell.exe だけを終了します。ホストに常駐処理、タスク、永続鍵は作成しません。署名観測モードの無名一時鍵は終了時にハンドルを解放します。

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

## 試験用の署名観測

このモードは、accept と Get-VM の照合結果を一度だけ署名し、Linux から既存の [verifyHypervHostEvidence](../../apps/broker/src/domain/hyperv-host-evidence.ts) を実行するための手動実証です。新しい検証器や製品の認証経路は作りません。MVP 完了条件の署名改変検出に関する部品実証であり、ログイン・Attestation・Policy・Credential の完了条件を満たしません。

実機での通信には毎回、本人の許可が必要です。Windows PowerShell 5.1 x64 の通常権限で無名一時 CNG 鍵の生成・署名には成功しましたが、同じ権限では Get-VM を実行できませんでした。試作用サービスは常設しません。

### コンパイルだけの安全な確認

本人が通常権限の Windows PowerShell 5.1 x64 で対象コミットと転送ファイルの SHA-256 を照合し、既存の `host.ps1 -CompileOnly` を実行します。新しい CNG 宣言もコンパイルしますが、鍵生成、Get-VM、署名、ソケット、設定変更は行いません。成功は compiled-only と終了コードで確認し、拒否された場合は保護設定を変更せず中止します。

### 別途許可後の一回の確認

必要な既存権限と試作用登録があり、実通信の許可がある場合だけ、前節の本人による手順のホスト起動に `-SignedObservation` を追加します。対象 VM の完全な ID はホストの Get-VM から指定します。CompileOnly との同時指定ではコンパイルだけを行います。

ホストは接続を待つ前に Microsoft Platform Crypto Provider で無名一時 ECDSA_P256 鍵を作り、公開点65バイトの SHA-256 指紋を publicPointSha256 として表示します。本人がこの64文字の小文字 hex を、ソケット応答とは独立した経路で Linux の操作者に伝えます。これは今回の鍵だけの一時固定であり、永続登録や TPM 出自の証明ではありません。CNG 呼び出しには UI を抑止するフラグを指定し、UI が必要な場合は失敗させます。鍵名、秘密鍵エクスポート、永続化、別プロバイダーへのフォールバックはありません。

Linux は Node.js 24 と Python 3 を使います。`node scripts/hyperv-peer/guest-signed.mjs --fingerprint` に、独立経路で受け取った指紋を引数として渡します。既存と同じ `--port` と `--timeout` も選べます。指紋未指定や引数不正は接続前に拒否します。ホストの合計ソケット期限内に開始できない場合は、その試行を失敗として終了し、自動再試行しません。

ゲストは実行ごとの32バイト乱数 challenge と固定の試験用識別子だけを送信します。ホストは要求長、文字種、末尾 EOF を検査し、最初の accept で得た VM ID と ExpectedVmId、その VM ID の Get-VM の Id と Running を照合した後だけ署名します。要求に VM ID、任意本文、署名対象データ、鍵参照を渡す入口はありません。

署名対象は #130 の10要素 UTF-8 JSON 配列です。VM ID と UTC epoch 秒の観測時刻はホストの実測値です。host、requestDigest、runGeneration、workload、presenterKeyRef は synthetic を含む試験専用の合成値で、実際のホスト登録、要求 digest、稼働世代、提示鍵の所持証明ではありません。有効期間は試験専用の60秒とし、ホストと Linux の時計を確認します。

ホストは SHA-256 の結果を NCryptSignHash に渡し、P1363 署名64バイトを作ります。公開鍵は ECS1 の72バイト blob から raw65バイトへ変換します。応答には公開鍵・payload・署名のみを base64 で返し、4096バイトを上限とします。ゲストは独立経路の指紋と公開点の SHA-256 が一致した場合だけ、その試験鍵と今回の challenge を #130 に渡します。応答中の鍵を無条件に信頼しません。

両端の終了コードとホストの peerVmId・inventoryVmId・Running を照合し、ゲストの trial-pinned-observation-verified、署名対象改変と別 challenge の拒否を確認します。ゲストの正常結果でも提示鍵所持・製品登録・TPM 出自は false のままです。公開鍵・署名本体・challenge を記録する必要はありません。対象コミット、実行環境、権限の前提、観測時刻、確認した段階、未確認の範囲を記録します。

秘密鍵と CNG ハンドル、接続は一回のプロセスの間だけ保持します。指紋は実行ごとに取り直し、製品の信頼済み鍵へ追加しません。試作自体はファイル保存や設定変更を行いません。既存のサービス登録の扱いと中断時の復旧は前節の手順に従い、所有が不明な設定を削除しません。

## 登録 PoP との合成ローカル結合

[#144 の実 CLI で作る登録 PoP との結合](../../docs/extensions/hyperv-guest-registration-pop.md#署名付き-vm-観測とのローカル結合)は `pnpm run test:guest-registration-pop` で検査します。合成ゲスト鍵、新規乱数 challenge、合成 P-256 ホスト鍵を使い、実 Broker 部品をローカル workerd で実行します。この検査では Windows、実鍵、VM ソケット、外部サービスを使いません。

結合では、固定 domain と PoP の payload・signature の正規 Base64url 文字列を含む三要素 JSON 配列の UTF-8 SHA-256 を、既存の署名観測形式の challenge に入れます。期待ゲスト鍵、独立経路のホスト指紋、VM ID、digest、両期限を照合します。観測の requestDigest・Workload・提示鍵欄などは引き続き合成値であり、製品の要求署名へ変換しません。

既存の送信 CLI と、副作用のない観測検証・PoP 準備・結合検証を分離しています。import だけでは送信も鍵生成も起きず、検証のやり直しで送信されることもありません。将来の実通信一回には別途承認が必要であり、過去の通信や操作を再実行する手順ではありません。送信失敗を自動再試行せず、packet・署名・challenge を永続ログへ残しません。

結合しても正規 VM による中継を排除できず、Windows はゲスト内の UID を観測しません。本人の同意、登録対応、TPM 出自、運用上の許可は未確認のままです。合成署名の成功を実 VM 接続の証拠や製品登録の成功とは扱いません。

### 別途承認を要する結合専用の一回送信

`guest-link-once.mjs` は、新規の結合試験専用です。Linux、Node.js 24、事前にビルドした当該 tree の `target/debug/mitomein`、インストール済みの検証依存が必要です。既存試験の50098とは異なる `--port 50099` だけを受け付けます。完全な非ゼロ UUID の `--vm`、独立経路で受け取った小文字64桁 hex の `--fingerprint`、明示的な `--send-once` がすべて揃った場合だけ送信します。フラグの指定自体を本人承認の証明とは扱わず、本人と Windows 担当が別途承認・準備した場合だけ使います。

`--offline-only` を `--send-once` の代わりに指定すると、同じ VM ID と port の検査、依存の読み込み、一時鍵の初期化、実 CLI の登録 PoP 生成、実 Broker 部品による鍵所持検証までを行い、Python やソケットを呼びません。このモードではホスト指紋を必要としません。送信フラグとの併用は拒否します。import だけではこれらの処理も実行しません。

処理は専用の0700一時ディレクトリに試験鍵を一個だけ作り、固定の `.invalid` origin、合成 host・workload、実 UID、指定 VM ID、新規乱数を PoP に含めます。送信モードでは検証済みの digest だけを既存 `guest.py` に渡して一回送信し、応答時点の現在時刻で結合を再検証します。鍵、PoP、UID は Windows に渡しません。正常終了・捕捉した失敗では finally で一時鍵と作業先を削除してから結果を出します。強制終了やホスト停止では削除完了を保証しません。

出力は固定の結果分類と真偽だけで、UID、鍵指紋、packet、署名、challenge、子プロセスのエラー詳細を出しません。失敗時は送信を試みたかだけを区別し、送信結果不明でも再送しません。自動検査は import、引数拒否、offline-only、作業先削除に限り、VM 通信を行いません。

### 50099 の実機結合結果（実施済み・再試行禁止）

Windows 11 build 26300 の実施者が本人の個別同意を得て、両端のコミット `ced5861ad8bdb0ad6449f309b4acfe47f1918d7b` と指定ファイルの SHA-256 を照合し、実通信を一回行いました。ホストは `peer-running-observed` で、接続元と管理情報と期待した VM ID が一致し、Running を確認して署名しました。ゲストは `trial-guest-link-verified` で、試験用ゲスト鍵の所持証明と、そのダイジェストに対するホストの署名付き観測の両方を検証しました。ホストとゲストの終了値はそれぞれ 0 でした。製品への登録は行っていません。

ゲストの終了処理が完了し、実施者は 50099 の一時登録が残っていないことを確認しました。Windows の保護作業先は最初の削除に失敗し、清掃専用の追加昇格で削除後に不在を確認しました。通常の作業先も削除済みです。UAC は試験と清掃で計 2 回、実通信は 1 回です。

## この変更で実行できる検査

Linux では `node scripts/hyperv-peer/guest-signed.mjs --help` と `python3 scripts/hyperv-peer/guest.py --help` と `python3 -m py_compile scripts/hyperv-peer/guest.py` を通信なしで実行できます。後者が作る同ディレクトリ内の __pycache__ は検査後に削除できます。不正な port/timeout も接続前に拒否します。これらの検査だけでは Windows 側の動作や通信の成立は確認できません。

## 署名付き実通信の結果

2026-12-28、コミット `39eac8aa0ea4ccc4a720bd69c903b355daa291ee` で、Windows 11 Pro build 26300 と Linux VM の間で一度だけ実行しました。本人が UAC を承認し、対象 VM だけが稼働していることを確認して試作用サービスを一時登録しました。試験後に登録は削除済みです。

ホストは `peer-running-observed` を返し、指定 ID、Winsock の accept が返した VM ID、Get-VM の ID、ゲストが検証した署名内の ID が一致しました。観測時の状態は Running でした。ゲストは別経路で受け取った公開鍵指紋と署名を確認し、改変した本文と別チャレンジを拒否して終了コード 0 を返しました。

ホスト側は同じ PowerShell プロセス内でスクリプトを呼び出したため、成功時の `$LASTEXITCODE` が空でした。これを 0 と比較した外側のラッパーは終了コード 1 を返しました。両端の JSON で通信と署名照合は確認しましたが、ホスト単体の終了コードは未取得です。次回の終了コード確認には独立した PowerShell プロセスを使います。
