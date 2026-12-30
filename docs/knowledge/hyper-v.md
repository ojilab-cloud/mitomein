# Hyper-V と Windows の公開仕様のメモ

Windows ホストと Linux ゲストの認証を調べたときに参照した、OS と API の公開仕様を出典つきで記す。第三者の報告は、公式の仕様と区別して記す。出典は 2026-12-29 に確認し、調査記録（#149、#198）に記録した。特定の端末での観測は[調査記録](../evidence/hyperv/host-guest-authentication.md)、判断ごとの整理は [Windows と Hyper-V の認証に使える証拠](windows-hyper-v/README.md)に置く。

## Host Compute Service の照会と解放

- [HcsOpenComputeSystem](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsopencomputesystem) は、アクセス指定に `GENERIC_ALL` を要求する。
- [HcsEnumerateComputeSystems](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsenumeratecomputesystems) は、照会の対象を指定できる。
- 結果文書は [LocalFree](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcswaitforoperationresult) で解放する。

## VM の世代を表す識別子

- VM の世代番号、VM ID、VM Generation ID、通常の起動ごとの識別子は別物である。
- [Linux 6.8 の vmgenid](https://github.com/torvalds/linux/blob/v6.8/drivers/virt/vmgenid.c) は、VM Generation Counter の値を乱数プールの更新に使う。値をユーザー空間から直接取得するための API は確認できなかった。

## Hyper-V Socket の一時停止時の接続維持

- [Windows SDK の hvsocket.h](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/hvsocket.h) は、`HVSOCKET_CONNECTED_SUSPEND` の非ゼロ指定で、VM の一時停止を越えて接続を維持すると説明する。

## WMI の読み取り権限とプロバイダーの認可

- WMI の [Enable Account](https://learn.microsoft.com/en-us/windows/win32/wmisdk/access-to-wmi-namespaces) は、名前空間内のインスタンスの読み取りを許す。
- 名前空間への接続後に、[プロバイダーが独自に認可する](https://learn.microsoft.com/en-us/windows/win32/wmisdk/maintaining-wmi-security)。接続に成功しても、対象の VM が見えるとは限らない。
- [Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem) の提供元は VMMS で、UAC による制限を受ける場合がある。

## Hyper-V Administrators グループの権限

- Windows Server の[グループの説明](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)では、Hyper-V Administrators は Hyper-V の全機能を利用できる。読み取り専用のグループではない。

## CNG の鍵作成、プロパティ指定、ハンドル解放

- [NCryptCreatePersistedKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey) は、永続鍵を作成してプロバイダーに保存する。作成後に [NCryptSetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsetproperty) でプロパティを指定でき、[NCryptFinalizeKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfinalizekey) を呼ぶまでは鍵を使えない。
- この順序だけでは、名前や保護情報が別のプロセスから見える時点は決まらない。鍵を使えないことと、別の主体が鍵を開いたり設定を変えたりできないことは別の条件である。
- [鍵のプロパティ一覧](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers)によると、`Security Descr Support` の 1 は、プロバイダーが鍵のセキュリティ記述子（SD）に対応することを示す。`Security Descr` の対象は永続鍵だけである。
- NCryptSetProperty の仕様は、`NCRYPT_PERSIST_FLAG` を鍵とともにプロパティを保存する指定と説明する。初回の保存と SD の適用を不可分にするとは記載していない。組込み値を上書きしない `NCRYPT_PERSIST_ONLY_FLAG` は、SD には使用できない。
- ハンドルの解放は [NCryptFreeObject](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfreeobject) で行う。[NCryptDeleteKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptdeletekey) は鍵を削除し、成功時にはハンドルも解放する。ハンドルの解放と鍵の削除は別の操作である。解放に成功しても、未完成の鍵の名前や資源が残っていないとは判断できない。

## PCP 鍵の SD と継承した許可

- [Microsoft Q&A の投稿](https://learn.microsoft.com/en-us/answers/questions/6041604/microsoft-platform-crypto-provider-protected-dacl)は、Microsoft Platform Crypto Provider（PCP）のユーザー鍵に SD を指定しても、継承した許可が残ったと報告する。公式の仕様ではなく、第三者による観測である。ビルドと鍵の保存範囲は、[マシン鍵の保存先候補の観測](../evidence/hyperv/host-guest-authentication.md#マシン鍵の保存先候補で観測した継承条件)とは異なる。
