# 試験鍵の所有者エラーの事後調査

Windows 11 Pro build 26300 で、[PR #214](https://github.com/ojilab-cloud/mitomein/pull/214) の `b5b02cb` を実行した。管理プログラムの終了値は `0x53FD965B` だった。2026-12-30 に同じホストで既存の記録を調べ、試験鍵に対する所有者エラーを確認した。鍵の作成を再試行せず、既存の鍵も開いていない。以下の時刻は UTC である。

## 実行時の記録

鍵を作成するのは専用サービスではなく、UAC で昇格した `TrialManager.exe` である。試験版では鍵の所有者とグループに SYSTEM を指定し、専用サービスの SID にだけ読み取りを許す。管理側は設定を読み戻して照合した後に `NCryptFinalizeKey` を呼ぶ。これは実装上の順序であり、当日の到達点を示すものではない。

| 2026-12-29 の時刻 | 記録 | 観測した内容 |
| --- | --- | --- |
| 14:37:00.475 | System 7045 | 試験サービスの登録 |
| 14:37:00.491 | System 7040 | 起動種別の変更 |
| 14:37:37.7613949 | Crypto-NCrypt/Operational 1 | 試験鍵名に一致。`TrialManager.exe`、Microsoft Platform Crypto Provider、`OperationType=11`、`Status=0x8007051B` |
| 14:37:38.300 | Security 4634 | 試験サービスのアカウントのログオフ |

`0x8007051B` は Win32 エラー 1307（`ERROR_INVALID_OWNER`）に対応する。イベントの説明とテンプレートには操作名がなく、操作番号の型は `UInt32` だった。鍵の属性設定で拒否されたのか、設定を受け付けた後に保存時の処理で拒否されたのかは区別できない。鍵の残存も不明である。

## 後日の照会

- `inventory-01`：サービスは停止中でプロセス ID は 0 だった。登録先は想定したパスと一致し、配置先、実行ファイル、未ロードの専用プロファイルが残っていた。
- `observe-02`：通常権限で System の記録を取得した。他の四つの照会は外側の例外しか返さず、原因を区別できなかった。
- `observe-03`：昇格して対象名に一致する既存イベントを照会した。Security と Crypto-NCrypt から上表の記録を取得した。照会時点で CAPI2 は無効で、指定した TPM-WMI の Operational ログは見つからなかった。
- `observe-04`：同じ時刻の Crypto-NCrypt イベントから操作番号とプロセスを確認した。照会時の昇格セッションでは、利用者とトークンの既定の所有者はいずれも SYSTEM ではなく、所属グループにも SYSTEM はなかった。スレッドトークンはなく、`SeRestorePrivilege` と `SeTakeOwnershipPrivilege` はともに無効だった。

最後の観測は試験時のトークンを復元したものではない。特権の状態が原因だったとは断定できない。[別の試験](pre-finalize.md)では同じ所有者を指定して未完成の鍵から読み戻せたが、保存は試みていない。[所有者の指定と保存の違い](../../knowledge/windows-hyper-v/host-key.md#所有者の指定と保存)を参照する。

## 新規試験鍵の保存と署名

同じホストで、製品のサービスではなく調査用の単独プログラムを使った。先の試験鍵は再利用していない。

`owner-05` では昇格管理者のスレッドで `SeRestorePrivilege` を有効にし、Microsoft Platform Crypto Provider に新規の machine 鍵を作成した。Export Policy、Key Usage、SYSTEM 所有のセキュリティ記述子の設定、`NCryptFinalizeKey`、特権の復元はいずれも成功した。復元後の削除は `0x80090009` で失敗した。ハンドルは解放し、削除は再試行していない。前回とはプログラムも異なるため、特権だけが成否を分けたとは断定できない。

`sign-10` と `sign-11` では、手動起動の一時サービスを専用仮想アカウントで実行した。保存した試験鍵の名前で鍵を開き、毎回新しい乱数に署名した。署名は 64 バイトで、取得した公開座標を P-256 として検証できた。メッセージを変更すると検証は失敗した。いずれも終了後にサービス登録と一時配置先を削除し、鍵は維持した。

| `sign-11` の観測対象 | 結果 |
| --- | --- |
| プロバイダーと TPM | Impl Type は 1、TBS はバージョン 2。PCP_TPM2BNAME は 34 バイトで先頭は SHA-256 の識別子 |
| 鍵 | Key Type は 32、Export Policy は 0、Key Usage は 2 |
| 署名方式 | 表示名は ECDSA、曲線名は nistP256、公開鍵の magic は `0x31534345`、各座標は 32 バイト |
| 所有者とグループ | ともに SYSTEM |
| セキュリティ記述子 | 92 バイト。DiscretionaryAclPresent、DiscretionaryAclAutoInherited、DiscretionaryAclProtected、SelfRelative |
| DACL | 専用サービス SID への明示的な許可一件。ACE フラグなし、マスクは `0x00120089` |

作成時に指定した `GENERIC_READ` と保存後のアクセスマスクは数値が異なる。DACL には作成時になかった `DiscretionaryAclAutoInherited` も付いた。サービスによる署名の成功は、他の主体からの拒否、初回保存時の保護、物理 TPM であることの独立した証明を意味しない。作成時の公開鍵との照合、運用鍵の登録、Console のチャレンジへの署名は行っていない。
