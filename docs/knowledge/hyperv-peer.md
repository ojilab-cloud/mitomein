# Hyper-V ホスト側試作が参照する Windows の公開仕様

[Hyper-V ホスト側試作](../architecture/hyperv-peer/index.html)が前提とする Microsoft の公開仕様の出典である。仕様の記述と、実機での成功は区別する。実機の結果は[観測記録](../evidence/hyperv-peer/peer-probe.md)にある。判断ごとに整理した知見は[Windows と Hyper-V の認証に使える証拠](windows-hyper-v/README.md)を参照する。

確認日を記していない節は、原文に確認日の記録がない。

## Hyper-V Socket と接続元アドレス

2026-12-28 に確認した。

- [Hyper-V Sockets](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/make-integration-service)：Windows 10 以降のホスト、Linux の VSOCKET と HYPERV_VSOCKETS、AF_HYPERV・SOCK_STREAM・HV_PROTOCOL_RAW、SOCKADDR_HV、VM ID、サービスの登録を規定する。
- 同仕様の Linux VSOCK template は `00000000-facb-11e6-bd58-64006a7986d3` である。先頭の 32 bit（Data1）を port の整数値に置き換える。port 50098 は 16 進数 c3b2 なので、サービス GUID は `0000c3b2-facb-11e6-bd58-64006a7986d3` になる。ランダム GUID は Linux 用には使わない。
- [Winsock accept](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-accept)：addr は通信層が認識した接続元のアドレスである。Linux と Windows の対象構成で具体的な VmId が返るかは仕様からは決まらず、実機で確認する項目である。
- サービス登録はホストの HKLM に必要で、管理者操作である。登録は VM との直接通信を許す変更であり、単なる表示名の追加ではない。

## accept のエラーコード

- [Winsock accept](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-accept)は、10054（WSAECONNRESET）を、受け付ける前に相手が切断した場合と定める。10053（WSAECONNABORTED）の記載はない。
- [Windows Sockets Error Codes](https://learn.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2)は、10053 を確立済みの接続をホスト側が中断した場合と定める。

## 一時停止と接続の維持

Windows SDK の hvsocket.h は、HVSOCKET_CONNECTED_SUSPEND に非ゼロを指定すると VM の一時停止を越えて接続を維持すると説明する。

## 鍵の属性と TPM の装置情報

- [Key Storage Property Identifiers](https://learn.microsoft.com/en-us/windows/win32/seccng/key-storage-property-identifiers)：Impl Type は provider の属性、Export Policy・Key Usage・Key Type は鍵の属性である。Security Descr は永続鍵のアクセス制御の属性で、Security Descr Support とともにここで定義される。
- [NCryptOpenKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenkey)：machine scope と silent の指定、および存在する鍵を開く契約を定める。
- [NCryptGetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptgetproperty)：サイズ照会と属性取得、owner と DACL の取得フラグを定める。
- [NCryptSetProperty](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsetproperty)：owner と DACL の指定フラグを定める。
- [NCryptCreatePersistedKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey)：machine scope と、overwrite 無指定時の NTE_EXISTS を定める。
- [NCryptOpenStorageProvider](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenstorageprovider)：サービスの開始処理からの呼び出しを禁じる。デッドロックの恐れがあるためである。
- [Tbsi_GetDeviceInfo](https://learn.microsoft.com/en-us/windows/win32/api/tbs/nf-tbs-tbsi_getdeviceinfo) と [TPM_DEVICE_INFO](https://learn.microsoft.com/en-us/windows/win32/api/tbs/ns-tbs-tpm_device_info)：TPM version のローカル照会を定める。装置情報から対象鍵の出自は決まらない。

## サービスの主体と特権

- [SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)：UNRESTRICTED と RESTRICTED のトークンへの追加条件を定める。
- [SERVICE_REQUIRED_PRIVILEGES_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow)：サービスに残す特権の指定と、未設定時の扱いを定める。
- [NetworkService Account](https://learn.microsoft.com/en-us/windows/win32/services/networkservice-account)：NetworkService の既定の特権を示す。

## VM の管理情報

[Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem)：`root\virtualization\v2` で VM を表すクラスである。EnabledState、HealthState、OperationalStatus を持つ。

## ファイルの開き直しと削除指定

Microsoft Learn で確認した。`ReOpenFile` の共有条件、`NtCreateFile`、`SetFileInformationByHandle`、`BOOLEAN` の型、`GetLastError` は、2026-12-29 の[調査記録](../evidence/hyperv/host-guest-authentication.md#ファイル削除のどこを切り分けるか)（#194）で参照した出典である。

- [ReOpenFile](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reopenfile)：元のハンドルは `CreateFile` で作ったものであることを前提とする。新たに求めるアクセス権は既存ハンドルの共有条件と、新しい共有条件は既存ハンドルのアクセス権と、それぞれ整合しなければならない。
- [NtCreateFile](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile)：`CreateFile` とは別の API である。作ったハンドルを `ReOpenFile` に渡した場合の動作は、`ReOpenFile` の記載からは決まらない。
- [SetFileInformationByHandle](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-setfileinformationbyhandle)：`FileDispositionInfo` は情報クラス 4 である。削除を指定するには、ハンドルに `DELETE` 権限が必要である。
- [FILE_DISPOSITION_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_disposition_info)：唯一のメンバーは 1 バイトの `BOOLEAN` で、`BOOL` ではない。[Windows Data Types](https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types) は `BOOLEAN` を `BYTE` と定義する。定義は Microsoft の [WinBase.h](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/WinBase.h) とも一致する。
- [GetLastError](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-getlasterror)：呼び出したスレッドの直近の Win32 エラー番号を返す。

## ファイル ID の照会

2026-12-29 の[調査記録](../evidence/hyperv/host-guest-authentication.md#鍵を使わない一時サービスの起動と清掃)（#194）で参照した出典である。

- [fsutil file](https://learn.microsoft.com/ja-jp/windows-server/administration/windows-commands/fsutil-file)：`queryfileid` の用途を定める。出力の末尾が ID であるとは定めていない。
