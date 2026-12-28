# ゲスト登録専用の Hyper-V Socket 受信処理（未接続の試作）

[登録専用観測の payload](../service-wire/README.md) · [Hyper-V Socket の試作](../README.md) · [登録専用 PoP](../../../docs/extensions/hyperv-guest-registration-pop.md)

#98 の Windows ホストサービスのうち、ゲストから登録専用 PoP を1件受け取り、署名済み観測を1件返す部分です。C# 5 と標準 .NET Framework だけを使い、`unsafe` は使いません。実サービス、鍵、VM 管理情報、CLI、Broker には接続していません。

- [HyperVRegistrationSocket.cs](HyperVRegistrationSocket.cs): AF_HYPERV の待ち受け、期限、停止、解放。
- [GuestRegistrationExchange.cs](GuestRegistrationExchange.cs): 1要求の解析、観測の生成、署名器の呼び出し、応答。

## フレーム仕様 v1

接続先は `AF_VSOCK` の親ホスト（CID 2）です。port は構成値で、49152〜65535 に限ります。既定値は決めていません。整数は符号なし big-endian、文字列は ASCII です。先頭行の末尾は LF 1 byte です。

ゲストからホストへの要求:

| 順 | 長さ（byte） | 内容 |
| --- | --- | --- |
| 1 | 46 | `mitomein-hyperv-guest-registration-request-v1` と LF |
| 2 | 2 | PoP payload の長さ N（1〜16384） |
| 3 | N | CLI が出力した PoP `payload` の Base64url 文字列。復号せずそのまま送る |
| 4 | 4412 | CLI が出力した PoP `signature` の Base64url 文字列。復号せずそのまま送る |
| 5 | 0 | 送信方向を閉じる（`SHUT_WR`）。ホストはこれを確認するまで処理しない |

ホストからゲストへの応答:

| 順 | 長さ（byte） | 内容 |
| --- | --- | --- |
| 1 | 47 | `mitomein-hyperv-guest-registration-response-v1` と LF |
| 2 | 2 | 観測 payload の長さ M（1〜4096） |
| 3 | M | 観測 payload の生の bytes |
| 4 | 64 | P-256 ECDSA/SHA-256 の署名。P1363 形式の r‖s |
| 5 | 0 | 接続の終了 |

1接続で扱う要求は1件です。拒否、期限切れ、停止、署名失敗では応答を1 byte も送らずに閉じ、理由も返しません。ゲストは、全長を受信して終了まで確認できた応答だけを使います。応答の途中で切れた場合は破棄します。ゲストには host 公開鍵の信頼設定がないため、応答の真正性は Broker が検証します。

要求に VM ID、親登録、origin、digest を別に指定する欄はありません。PoP の中にある値は、ホスト側の値と照合する対象としてだけ使います。

## 境界

- **VM ID:** accept が返したアドレスから取得します。接続を表す型は待ち受け処理だけが作るため、呼び出し側は VM ID を差し替えられません。ゼロの VM ID と AF_HYPERV 以外のアドレスは、読まずに閉じます。
- **信頼設定と管理照会:** 接続とは別の引数で渡します。照会の例外と結果なしは、状態不明として拒否します。構成値が不正なら信頼設定の型を作れません。
- **署名器:** 検証済みの `GuestRegistrationObservation` だけを受け取ります。任意の bytes や hash を渡す入口はありません。返り値が64 byte でない場合と例外は失敗として扱います。長さ以外は検証しません。
- **期限:** accept からの合計時間で、構成時に1〜120秒から選びます。少しずつ送り続けても延長しません。
- **停止:** 待機中は最大約250ミリ秒ごとに停止要求を確認します。署名後も送信前に確認します。
- **解放:** どの結果でも接続を閉じ、Winsock の参照を一度だけ戻します。

管理照会と署名器の実行中は、期限や停止で中断できません。戻った時点で確認して拒否します。実装する側が、それぞれの所要時間に上限を設ける必要があります。

接続は1件ずつ処理します。ある VM が接続を占有すると、他の VM は最大で期限まで待ちます。VM ごとの頻度制限はありません。`Answered` はソケットへの書き込み完了を示し、ゲストの受信や登録の成功を示しません。

## ローカル検査

`node scripts/hyperv-peer/service-transport/check.mjs --mono-root <Mono の展開先>` を実行します。Linux、C コンパイラ、展開済みの Mono 6.8 が必要です。`pnpm run check` には含めていません。

検査では、上の C# と登録専用観測の実装を Mono で動かし、`Ws2_32.dll` を[メモリー上の代替](synthetic-winsock.c)へ差し替えます。ソケットは開きません。PoP は形だけを合わせた乱数、署名は[検査専用の目印](SyntheticTransport.cs)で、どちらも暗号上の証拠ではありません。

2026-12-29 に Linux x64、Node.js 24.24.0 と 26.12.1、Mono 6.8.0.105 で成功しました。C# は `-unsafe` なし、警告をエラーとする設定でコンパイルしました。

- 一括、1 byte ずつ、7 byte ずつの受信で、期待どおりの応答全体を返しました。
- 残る44件は、完全な応答を返さずに終わりました。別用途と別版の先頭行、長さ0と超過、余分な bytes、2件目の要求、途中切断、要求した長さを超える送受信の返り値、対象・時計・管理状態の不一致、署名器の失敗、低速送信、無送信、処理中の停止を含みます。
- 全件で、ソケットと Winsock の参照が残らず、管理照会は accept の VM ID だけを対象にしました。

## Windows 標準コンパイラでの確認

Windows 11 Pro で `e7e235d` の受信処理2ファイルと登録観測生成部品の SHA-256 を照合しました。一般権限で .NET Framework 付属の x64 版 csc を使い、C# 5、x64、警告をエラーとする設定で、`/unsafe` なしでコンパイルできました。終了値は 0 で、DLL の生成を確認しました。DLL は読み込まず、試験用のソースと作業先を含めて削除しました。

## 未確認の範囲

Windows での実行、実際の AF_HYPERV の accept・切断・半閉鎖、サービスの停止処理との接続、低権限での管理照会、TPM 鍵の署名、Linux 側の送受信、この受信処理を通した Broker 照合は未確認です。メモリー上の代替は、この実装が前提とする Winsock の動作を再現しただけで、Windows の動作の証拠ではありません。
