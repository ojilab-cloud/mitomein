# 接続元 VM の稼働状態の照会（試作）

[接続元の試験](../README.md) · [初回セットアップ条件](../HOST-SETUP.md) · [管理情報の権限に関する実測](../LOGON.md#ソケットと-vm-管理情報の権限の違い)

Hyper-V Socket の accept で得た VM ID を一つだけ受け取り、その VM がホストの管理情報で正常に稼働中かを調べる、読み取り専用の部品です。C# 5 と .NET Framework 標準の System.Management を使います。サービス、ソケット、署名には接続していません。Windows 実機では一般権限と一時昇格した対話プロセスで比較しました。

## 照会と受理の条件

`RunningVmInventory.RequireRunning` は、ローカルの `root\virtualization\v2` にある [Msvm_ComputerSystem](https://learn.microsoft.com/en-us/windows/win32/hyperv_v2/msvm-computersystem) を、VM ID と Name の一致を条件に照会します。条件に入る可変値は GUID の正規表記だけで、ほかの VM は列挙しません。次をすべて満たすときだけ、VM ID を返します。

| 項目 | 条件 |
| --- | --- |
| 入力 | ゼロではない GUID |
| 件数 | ちょうど一件 |
| CreationClassName / Name | Msvm_ComputerSystem / 入力の GUID と全桁一致 |
| EnabledState | 2（Enabled） |
| HealthState | 5（OK） |
| OperationalStatus | 値が 2（OK）の一件だけ |

EnabledState だけでは、移行、チェックポイントの適用、重大な異常などが重なった稼働を区別できないため、残りの二項目も求めます。正常に稼働していても、チェックポイントの作成中などは拒否します。RequestedState は実際の値を確認していないので、判定に使いません。

## 拒否

条件を満たさなければ `VmInventoryRefusedException` を投げます。例外に含めるのは次の理由だけで、VM ID や WMI のメッセージは含めません。

| 理由 | 状況 |
| --- | --- |
| Target | VM ID がゼロ |
| TimedOut | 待ち合わせを含めて 5 秒以内に終わらない |
| AccessDenied | WMI が権限不足を返した |
| NotVisible | 該当する VM が見えない |
| Ambiguous | 二件以上返った |
| Malformed | 値の欠落、型の不一致、ID やクラスの不一致 |
| NotRunning | 停止、一時停止、移行中、異常など |
| QueryFailed | その他の例外 |

**権限が足りない場合に WMI がエラーではなく 0 件を返す可能性があります。** そのため NotVisible を、VM が存在しない証拠として扱いません。どの理由でも、再試行、権限の昇格、ゲストの申告や別の API による補完はしません。

応答しない WMI 呼び出しは取り消せません。スレッドが溜まらないよう照会は一度に一件とし、後続は制限時間まで順番を待ちます。呼び出しが戻らない間は、後続もすべて TimedOut になります。遅れて届いた結果は使いません。

## 登録用観測への接続

[コミット d0842fb の GuestRegistrationObservation](https://github.com/ojilab-cloud/mitomein/blob/d0842fbc9237510a893880b1601efce75d41376e/scripts/hyperv-peer/service-wire/GuestRegistrationObservation.cs) は、VM ID を渡すと `HyperVInventoryEntry` を返す関数を求め、ID の一致と State が文字列 `Running` であることを確認します。統合時は、この部品が返した ID と `Running` から entry を作る関数を渡します。型の重複を避けるため、ここでは entry を定義しません。拒否の例外はそのまま呼び出し元へ伝わるので、統合側で Inventory の拒否として扱う必要があります。

結果は照会した時点の観測です。その後の稼働継続や、復元の前後で同じ VM であることは保証しません。

## サービスの権限との未解決の関係

一般権限では既存の Get-VM と HCS の照会が拒否されています。専用サービスは Administrators にも Hyper-V Administrators にも追加しない方針なので、この照会も拒否される可能性があります。この部品は権限を補いません。専用サービスに管理情報の読み取りを認める方法は、権限の上限に関わるため本人が決めます。

## 合成検査

Linux で `tests/check.sh` に Mono 6.8 を展開したディレクトリを渡します。Mono の展開先に System.Management がないため、使用するメンバーだけを再現した `tests/FakeSystemManagement.cs` に対してコンパイルし、動かします。照会先、受理条件、各拒否、制限時間、並行照会、WMI オブジェクトの解放を確認します。

2026-12-29 に Linux x64 と Mono 6.8.0.105 で全項目が成功しました。偽の実装は WQL を評価せず、本物の API との一致も保証しません。

## Windows での直接照会

Windows 11 Pro で `afa194c` のソースの SHA-256 を照合し、標準の x64 版 csc と System.Management.dll でコンパイルできました。別の試験で同じソースを照合してビルドし、一般権限の対話プロセスから対象 VM 一台に対して `RequireRunning` を一度呼びました。結果は `NotVisible` でした。プロセス終了後に試験用のソース、DLL、作業先を削除しました。

最初の行を取得できず、稼働判定の前に拒否しました。アクセス拒否の例外とは区別しています。対象が見えなかった理由、管理権限の必要性、専用サービスからの可視性は、この結果だけでは分かりません。

別途、本人の承認で一時昇格し、同じソースと同じ対象で一度だけ照会しました。保護した作業先でも SHA-256 を照合し、コンパイルに成功しました。`RequireRunning` は対象と一致する ID を返しました。つまり、この時点では一件だけ取得でき、上記の型・状態の検査をすべて通過しました。終了後、保護先の削除と通常作業先の清掃を確認しました。

この比較は異なる時点での観測です。一般権限で 0 件だった原因が権限差だけとは断定できず、サービスの常時昇格が必要とも判断できません。グループや ACL は変更していません。

## 未確認の範囲

- 停止や移行中の状態値と型
- 専用サービスの権限での応答と、権限不足が例外になるか 0 件になるか
- 専用サービスでも照会の所要時間が 5 秒に収まるか
