# Hyper-V と Windows の公開仕様のメモ

Windows ホストと Linux ゲストの認証を調べたときに参照した、OS と API の公開仕様を出典つきで記す。出典は 2026-12-29 に確認し、調査記録（#149）に記録した。特定の端末での観測は[調査記録](../evidence/hyperv/host-guest-authentication.md)、判断ごとの整理は [Windows と Hyper-V の認証に使える証拠](windows-hyper-v/README.md)に置く。

## Host Compute Service の照会と解放

- [HcsOpenComputeSystem](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsopencomputesystem) は、アクセス指定に `GENERIC_ALL` を要求する。
- [HcsEnumerateComputeSystems](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcsenumeratecomputesystems) は、照会の対象を指定できる。
- 結果文書は [LocalFree](https://learn.microsoft.com/en-us/virtualization/api/hcs/reference/hcswaitforoperationresult) で解放する。

## VM の世代を表す識別子

- VM の世代番号、VM ID、VM Generation ID、通常の起動ごとの識別子は別物である。
- [Linux 6.8 の vmgenid](https://github.com/torvalds/linux/blob/v6.8/drivers/virt/vmgenid.c) は、VM Generation Counter の値を乱数プールの更新に使う。値をユーザー空間から直接取得するための API は確認できなかった。
- [VM Generation ID](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/virtual-machine-generation-identifier) は、ゲスト側で、復元などによる時間の巻き戻りを検出するための値である。
- VM Generation ID と、[Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem) の稼働時間や最終状態変更時刻のどれについても、毎回の起動・復元・移行で値が再利用されず、接続前にホストから新しい値を取得できるという保証は確認できなかった。

VM Generation ID の用途と、保証を確認できなかったことの二点は、[利用時の署名対象を作る部品](../contracts/hyperv-peer/runtime-binding.html)（#188）を追加した 2026-12-29 に記録した。調査記録（#149）とは別の確認である。

## Hyper-V Socket の一時停止時の接続維持

- [Windows SDK の hvsocket.h](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/hvsocket.h) は、`HVSOCKET_CONNECTED_SUSPEND` の非ゼロ指定で、VM の一時停止を越えて接続を維持すると説明する。

## WMI の読み取り権限とプロバイダーの認可

- WMI の [Enable Account](https://learn.microsoft.com/en-us/windows/win32/wmisdk/access-to-wmi-namespaces) は、名前空間内のインスタンスの読み取りを許す。
- 名前空間への接続後に、[プロバイダーが独自に認可する](https://learn.microsoft.com/en-us/windows/win32/wmisdk/maintaining-wmi-security)。接続に成功しても、対象の VM が見えるとは限らない。
- [Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem) の提供元は VMMS で、UAC による制限を受ける場合がある。

## Hyper-V Administrators グループの権限

- Windows Server の[グループの説明](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)では、Hyper-V Administrators は Hyper-V の全機能を利用できる。読み取り専用のグループではない。

## CNG の鍵作成、プロパティ指定、ハンドル解放

- 永続鍵の作成は [NCryptCreatePersistedKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey)、プロパティの指定は [NCryptSetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsetproperty)、ハンドルの解放は [NCryptFreeObject](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptfreeobject) で行う。ハンドルの解放と鍵の削除は別の操作である。
